#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PanaSetup — an active Easy IP Setup helper for macOS (Python 3 standard library only).

Does the same thing as Panasonic's Windows utility "EasyIP Setup Tool Plus", but from the browser:
  1) Detect / Camera List — broadcast UDP discovery of Panasonic cameras (ports 10670→/←10669)
  2) Network Settings      — change the camera's IP / netmask / gateway / DNS / HTTP port
  3) Web GUI               — open the camera's native web page
  4) Identify              — blink the camera's indicator (EXPERIMENTAL, see README)

The protocol was ported and verified byte-for-byte against two independent open-source implementations
(reverse engineering + real pcaps):
  • dPro-Software/PanasonicEasyIPsetupCore  (Swift, cameras AW-HE120/HE130)
  • bfranske/panasonic-ptz-ip-setup         (Python, verified on the AW-UE160-generation AW-UE80)
The codec is checked against real captured packets — see tests.py.

Run:      python3 panasetup.py
A browser will open at http://127.0.0.1:8770
"""

import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

# ──────────────────────────────────────────────────────────────────────────
#  Protocol constants
# ──────────────────────────────────────────────────────────────────────────
DISCOVERY_PORT = 10670          # the camera listens here; we send broadcast requests to it
ANNOUNCE_PORT = 10669           # the camera sends replies here; we bind to it as well
JSON_SEND_PORT = 10672          # JSON channel (Identify / authentication) — sending
JSON_RECV_PORT = 10671          # JSON channel — receiving the camera's replies
DUMMY_MAC = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00]
SIG = [0x20, 0x11, 0x1E, 0x11, 0x23, 0x1F, 0x1E, 0x19, 0x13]   # protocol signature

# TLV fields
F_IP, F_NETMASK, F_GATEWAY, F_DNS, F_PORT, F_SSL = 32, 33, 34, 35, 37, 40
F_IPV6_ADDR, F_IPV6_GW, F_IPV6_DNS, F_MTU = 64, 65, 66, 69
F_ALT_PORT, F_BROADCAST = 68, 164
F_MODEL_NEW, F_NAME_NEW, F_FLAG = 165, 166, 166
F_MODEL_OLD, F_NAME_OLD, F_FIRMWARE, F_BUILD = 167, 168, 169, 170
F_ALT_IP, F_ALT_NETMASK, F_ALT_GATEWAY, F_ALT_DNS = 160, 161, 162, 163
F_WINDOW, F_VENDOR1, F_VENDOR2, F_VENDOR_BYTE, F_FLAG_ALT = 180, 177, 178, 181, 182
F_USER, F_PASS = 183, 184       # login/password TLV fields for an authorized settings change

# Auxiliary fields carried over from the camera's reply into the settings-change request
AUX_FIELDS = {F_IPV6_ADDR, F_IPV6_GW, F_IPV6_DNS, F_MTU, F_BROADCAST, F_FLAG,
              F_FIRMWARE, F_BUILD, F_VENDOR1, F_VENDOR2, F_WINDOW, F_VENDOR_BYTE, F_FLAG_ALT}
DEFAULT_AUX = {
    F_IPV6_ADDR: [254, 128, 0, 0, 0, 0, 0, 0, 170, 19, 116, 255, 254, 118, 168, 107],
    F_IPV6_GW: [0] * 16,
    F_IPV6_DNS: [0] * 32,
    F_FLAG: [146],
}
RECONFIG_ORDER = [F_IP, F_NETMASK, F_GATEWAY, F_DNS, F_PORT, F_IPV6_ADDR, F_IPV6_GW,
                  F_IPV6_DNS, F_ALT_PORT, F_MTU, F_ALT_IP, F_ALT_NETMASK, F_ALT_GATEWAY,
                  F_ALT_DNS, F_BROADCAST, F_FLAG, F_FIRMWARE, F_BUILD, F_VENDOR1,
                  F_VENDOR2, F_WINDOW, F_VENDOR_BYTE, F_FLAG_ALT]


# ──────────────────────────────────────────────────────────────────────────
#  Binary datagram codec (verified against real packets in tests.py)
# ──────────────────────────────────────────────────────────────────────────
def _checksum(packet):
    """Checksum: (sum(all bytes except the last two) + 1) & 0xFFFF."""
    c = ((sum(packet[:-2]) & 0xFFFF) + 1) & 0xFFFF
    packet[-2] = (c >> 8) & 0xFF
    packet[-1] = c & 0xFF
    return bytes(packet)


def _set_len(packet):
    """Payload length = (total - 52) in bytes 2..3."""
    pl = len(packet) - 52
    packet[2] = (pl >> 8) & 0xFF
    packet[3] = pl & 0xFF


def _tlv(fid, value):
    return [(fid >> 8) & 0xFF, fid & 0xFF, (len(value) >> 8) & 0xFF, len(value) & 0xFF, *value]


def _cstr_bytes(s):
    return [*s.encode('ascii', 'ignore'), 0x00]


def build_discovery_request(src_mac, src_ip):
    p = [0x00, 0x01, 0x00, 0x2A, 0x00, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         *src_mac, *src_ip, 0x00, 0x00, *SIG, 0x00, 0x00, 0x00, 0x01,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0xFF, 0xF0, 0x00, 0x26,
         0x00, 0x20, 0x00, 0x21, 0x00, 0x22, 0x00, 0x23, 0x00, 0x25, 0x00, 0x28,
         0x00, 0x40, 0x00, 0x41, 0x00, 0x42, 0x00, 0x44,
         0x00, 0xA5, 0x00, 0xA6, 0x00, 0xA7, 0x00, 0xA8, 0x00, 0xAD,
         0x00, 0xB3, 0x00, 0xB4, 0x00, 0xB7, 0x00, 0xB8,
         0xFF, 0xFF, 0x00, 0x00]
    _set_len(p)
    return _checksum(p)


def _valid_trailer(p):
    if len(p) < 4 or p[-4:-2] != b'\xff\xff':
        return False
    return ((sum(p[:-2]) & 0xFFFF) + 1) & 0xFFFF == (p[-2] << 8) | p[-1]


def _tlv_index(p):
    idx = {}
    cursor = 58
    while cursor <= len(p) - 4:
        fid = (p[cursor] << 8) | p[cursor + 1]
        length = (p[cursor + 2] << 8) | p[cursor + 3]
        start, end = cursor + 4, cursor + 4 + length
        if end > len(p):
            break
        idx[fid] = (start, end)
        cursor = end
    return idx


def _ascii(b):
    if not b:
        return ""
    t = b.split(b'\x00', 1)[0].decode('ascii', 'replace').strip()
    if any(ord(c) < 32 or ord(c) > 126 for c in t):
        return ""
    return t


def _ip(b):
    return ".".join(str(x) for x in b) if b and len(b) >= 4 else None


def parse_announcement(p):
    """Parse the camera's reply. Returns a dict or None. Tolerant of new models."""
    if len(p) <= 58 or not _valid_trailer(p):
        return None
    idx = _tlv_index(p)

    def f(fid):
        if fid not in idx:
            return None
        a, b = idx[fid]
        return p[a:b]

    ipv = f(F_IP)
    if not ipv or len(ipv) < 4:
        return None
    # Integrity is already guaranteed by the checksum. Duplicate fields (IP/netmask/gateway/port)
    # do not match on some models (e.g. alt-DNS is zeroed on the AW-HE130) — so do NOT
    # reject by them, in order not to lose valid packets from newer cameras (UE150/UE160).
    dns = f(F_DNS) or b''
    port = f(F_PORT)
    model = _ascii(f(F_MODEL_OLD)) or _ascii(f(F_MODEL_NEW))
    name = _ascii(f(F_NAME_OLD)) or _ascii(f(F_NAME_NEW))
    fw = _ascii(f(F_FIRMWARE)) or _ascii(f(F_BUILD))
    https = None
    ssl = f(F_SSL)
    if ssl:
        https = ssl[0] != 0
    extra = {fid: list(p[a:b]) for fid, (a, b) in idx.items()}
    mac = list(p[6:12])
    return {
        'mac': mac,
        'mac_str': ":".join("%02x" % x for x in mac),
        'ip': _ip(ipv),
        'netmask': _ip(f(F_NETMASK)),
        'gateway': _ip(f(F_GATEWAY)),
        'dns1': _ip(dns[:4]) if len(dns) >= 4 else None,
        'dns2': _ip(dns[4:8]) if len(dns) >= 8 else None,
        'port': (port[0] << 8) | port[1] if port and len(port) >= 2 else 80,
        'model': model,
        'name': name,
        'firmware': fw,
        'https': https,
        'extra': extra,
    }


def build_reconfiguration_request(cfg, ip, netmask, gateway, dns1, dns2, port,
                                  src_mac, src_ip, username=None, password=None,
                                  profile=0x03):
    """Request to change the camera's network settings (addressed by the MAC from cfg)."""
    head = [0x00, 0x01, 0x00, 0x00, 0x00, 0x02, *cfg['mac'], *src_mac, *src_ip,
            0x00, 0x01, *SIG, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, profile, 0x00, 0x01, 0x00, 0x01, 0x00]
    pb = [(port >> 8) & 0xFF, port & 0xFF]
    vals = {
        F_IP: ip, F_NETMASK: netmask, F_GATEWAY: gateway, F_DNS: [*dns1, *dns2], F_PORT: pb,
        F_ALT_PORT: pb, F_ALT_IP: ip, F_ALT_NETMASK: netmask, F_ALT_GATEWAY: gateway,
        F_ALT_DNS: [*dns1, *dns2],
    }
    for fid, dv in DEFAULT_AUX.items():
        vals[fid] = list(dv)
    for fid, v in (cfg.get('extra') or {}).items():    # carry over aux fields from the camera's reply
        if fid in AUX_FIELDS:
            vals[fid] = list(v)
    packet = list(head)
    for fid in RECONFIG_ORDER:
        if fid in vals and vals[fid] is not None:
            packet += _tlv(fid, vals[fid])
    if username is not None:
        packet += _tlv(F_USER, _cstr_bytes(username))
    if password is not None:
        packet += _tlv(F_PASS, _cstr_bytes(password))
    packet += [0xFF, 0xFF, 0x00, 0x00]
    _set_len(packet)
    return _checksum(packet)


def parse_reconfig_ack(p):
    if len(p) < 37 or p[0:6] != bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x03]):
        return None
    return (p[35] << 8) | p[36]


# ──────────────────────────────────────────────────────────────────────────
#  JSON channel (Identify / authorization) — EXPERIMENTAL (see README)
# ──────────────────────────────────────────────────────────────────────────
def _pseudo_json(obj):
    """Serialize to Panasonic's "pseudo-JSON": trailing commas after every element."""
    if isinstance(obj, dict):
        return "{" + "".join('"%s":%s,' % (k, _pseudo_json(v)) for k, v in obj.items()) + "}"
    if isinstance(obj, list):
        return "[" + "".join(_pseudo_json(v) + "," for v in obj) + "]"
    return json.dumps(obj, ensure_ascii=False)


def _json_packet(obj):
    body = list(_pseudo_json(obj).encode('utf-8'))
    return _checksum(body + [0xFF, 0xFF, 0x00, 0x00])


def _strip_trailing_commas(txt):
    """Remove trailing commas before } or ], WITHOUT touching the contents of quoted strings."""
    out = []
    in_str = esc = False
    for i, ch in enumerate(txt):
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif ch == ',':
            j = i + 1
            while j < len(txt) and txt[j] in ' \t\r\n':
                j += 1
            if not (j < len(txt) and txt[j] in '}]'):   # comma not before a closing bracket — keep it
                out.append(ch)
        else:
            out.append(ch)
    return ''.join(out)


def _json_body(data):
    """Extract the JSON body from the camera's datagram (up to the 0xFF 0xFF marker)."""
    i = data.find(b'\xff\xff')
    raw = data[:i] if i >= 0 else data
    txt = raw.decode('utf-8', 'replace')
    try:
        return json.loads(txt)
    except Exception:
        pass
    try:
        return json.loads(_strip_trailing_commas(txt))
    except Exception:
        return None


def _mac_hyphen(mac):
    return "-".join("%02X" % x for x in mac)


def identify_via_json(cfg, iface, username, password, timeout=2.5):
    """EXPERIMENTAL: blink the indicator via the JSON channel (client_appeal:on)."""
    me = iface_for_ip(cfg.get('source') or cfg.get('ip'))
    if not me:
        ifs = interfaces(iface) or interfaces()
        me = ifs[0] if ifs else None
    if not me:
        return {'ok': False, 'reason': 'no network interface'}
    server_mac = _mac_hyphen(_mac_bytes(me.get('mac')))
    client_mac = _mac_hyphen(cfg['mac'])
    APPV = "1.5.6"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except OSError:
        pass
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        s.bind(('', JSON_RECV_PORT))
    except OSError as e:
        return {'ok': False, 'reason': f'could not bind port {JSON_RECV_PORT}: {e}'}
    s.settimeout(0.4)

    def send(obj):
        for dst in {me['broadcast'], '255.255.255.255', cfg.get('ip') or '255.255.255.255'}:
            try:
                s.sendto(_json_packet(obj), (dst, JSON_SEND_PORT))
            except OSError:
                pass

    try:
        send({"app_info": {"app_version": APPV, "app_operation": "Lookup"},
              "server_info": {"server_mac": server_mac, "server_ip": me['ip']}})
        send({"app_info": {"app_version": APPV, "app_operation": "Req-Pub"},
              "client_info": {"client_mac": client_mac},
              "server_info": {"server_mac": server_mac, "server_ip": me['ip']}})
        inform = None
        deadline = time.time() + timeout
        while time.time() < deadline and not inform:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            j = _json_body(data)
            if not j:
                continue
            ci = j.get('client_info', {})
            if j.get('app_info', {}).get('app_operation') == 'Inform' and \
                    ci.get('client_mac', '').upper() == client_mac.upper():
                inform = ci
        if not inform:
            return {'ok': False, 'reason': 'camera did not reply with Inform (check the 20-min window / credentials / model)'}
        rnd = inform.get('client_random_number', '')
        token = hashlib.md5(f"{username}:{password}:{rnd}".encode()).hexdigest().upper()
        setup = {
            "app_info": {"app_version": APPV, "app_operation": "Setup", "app_service": "Enable"},
            "client_info": {
                "client_mac": client_mac,
                "client_model": inform.get('client_model', cfg.get('model', '')),
                "client_name": inform.get('client_name', cfg.get('name', '')),
                "client_firmware_ver": inform.get('client_firmware_ver', ''),
                "client_status": inform.get('client_status', 'PowerOn'),
                "client_appeal": "on",
                "client_update_time": inform.get('client_update_time', ''),
                "client_random_number": rnd,
            },
            "server_info": {"server_mac": server_mac, "server_ip": me['ip'], "access_number": token},
        }
        send(setup)
        deadline = time.time() + 1.6
        while time.time() < deadline:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            j = _json_body(data)
            if j and j.get('app_info', {}).get('app_operation') == 'Ack-Client' and \
                    j.get('client_info', {}).get('client_mac', '').upper() == client_mac.upper():
                send({"app_info": {"app_version": APPV, "app_operation": "Ack-Server"},
                      "client_info": {"client_mac": client_mac},
                      "server_info": {"server_mac": server_mac, "server_ip": me['ip']}})
                return {'ok': True}
        return {'ok': False, 'reason': 'no Ack-Client (likely wrong login/password or the feature is unsupported)'}
    finally:
        s.close()


# ──────────────────────────────────────────────────────────────────────────
#  Network interfaces (parsing ifconfig — macOS)
# ──────────────────────────────────────────────────────────────────────────
def interfaces(only=None):
    try:
        out = subprocess.run(['ifconfig'], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return []
    res = []
    for block in re.split(r'\n(?=\w[\w.]*:)', out):
        name = block.split(':', 1)[0].strip().split()[0] if block.strip() else ''
        if not name:
            continue
        m = re.search(r'inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)'
                      r'(?: broadcast (\d+\.\d+\.\d+\.\d+))?', block)
        if not m or m.group(1).startswith('127.'):
            continue
        em = re.search(r'ether ([0-9a-fA-F:]{17})', block)
        ip, mask = m.group(1), int(m.group(2), 16)
        bcast = m.group(3) or _int_ip(_ip_int(ip) | (~mask & 0xFFFFFFFF))
        res.append({'name': name, 'ip': ip, 'mask': _int_ip(mask),
                    'broadcast': bcast, 'mac': em.group(1) if em else None})
    if only:
        return [t for t in res if t['name'] == only]   # empty if the interface disappeared (no silent fallback)
    return res


def _int_ip(v):
    return socket.inet_ntoa(struct.pack('>I', v & 0xFFFFFFFF))


def _ip_int(s):
    return struct.unpack('>I', socket.inet_aton(s))[0]


def ip_bytes(s):
    return list(socket.inet_aton(s))


def _mac_bytes(s):
    if not s:
        return DUMMY_MAC
    return [int(x, 16) for x in s.split(':')]


def iface_for_ip(ip):
    """The interface in whose subnet the given IP lives (or None)."""
    if not ip:
        return None
    try:
        ipi = _ip_int(ip)
    except OSError:
        return None
    for t in interfaces():
        m = _ip_int(t['mask'])
        if (ipi & m) == (_ip_int(t['ip']) & m):
            return t
    return None


# ──────────────────────────────────────────────────────────────────────────
#  UDP operations
# ──────────────────────────────────────────────────────────────────────────
LAST_SEEN = {}   # mac_str -> cfg (cache for settings changes: aux fields from the reply are needed)


def _bcast_socket(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except OSError:
        pass
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(('', port))
    return s


def discover(iface=None, timeout=2.5):
    cams = _discover_once(iface, timeout)
    if iface and not cams:        # selected interface is empty → try all of them (camera may be on another)
        cams = _discover_once(None, timeout)
    return cams


def _discover_once(iface, timeout):
    targets = interfaces(iface)
    if not targets:
        return []
    s = _bcast_socket(ANNOUNCE_PORT)
    s.settimeout(0.4)
    try:
        for t in targets:
            req = build_discovery_request(DUMMY_MAC, ip_bytes(t['ip']))
            for dst in {t['broadcast'], '255.255.255.255'}:
                try:
                    s.sendto(req, (dst, DISCOVERY_PORT))
                except OSError:
                    pass
        found = {}
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            cfg = parse_announcement(data)
            if cfg:
                cfg['source'] = addr[0]
                found[cfg['mac_str']] = cfg
                LAST_SEEN[cfg['mac_str']] = cfg
        # return to the outside without the "heavy" extra field
        return [{k: v for k, v in c.items() if k != 'extra'} for c in found.values()]
    finally:
        s.close()


def set_network(mac_str, ip, netmask, gateway, dns1, dns2, port,
                username=None, password=None, iface=None):
    cfg = LAST_SEEN.get(mac_str)
    if not cfg:
        discover(iface=iface, timeout=2.0)
        cfg = LAST_SEEN.get(mac_str)
    if not cfg:                    # we do not invent a camera: send only to ones actually found this session
        return {'ok': False, 'reason': 'camera not seen this session — run Search (Detect) first'}
    # source — the interface in the camera's subnet, not "the first one available"
    src_if = iface_for_ip(cfg.get('source') or cfg.get('ip'))
    if not src_if:
        cand = interfaces(iface) or interfaces()
        src_if = cand[0] if cand else None
    src_ip = ip_bytes(src_if['ip']) if src_if else [0, 0, 0, 0]
    src_mac = _mac_bytes(src_if.get('mac')) if src_if else DUMMY_MAC
    dsts = {'255.255.255.255'}
    if src_if:
        dsts.add(src_if['broadcast'])
    for k in ('source', 'ip'):
        if cfg.get(k):
            dsts.add(cfg[k])
    acked = None
    s = _bcast_socket(ANNOUNCE_PORT)
    s.settimeout(0.4)
    try:
        for profile in (0x03, 0x02):
            req = build_reconfiguration_request(
                cfg, ip_bytes(ip), ip_bytes(netmask), ip_bytes(gateway),
                ip_bytes(dns1), ip_bytes(dns2), port, src_mac, src_ip,
                username=username or None, password=password or None, profile=profile)
            for dst in dsts:
                for p in (ANNOUNCE_PORT, DISCOVERY_PORT):
                    try:
                        s.sendto(req, (dst, p))
                    except OSError:
                        pass
        deadline = time.time() + 2.5
        while time.time() < deadline and acked is None:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            ack = parse_reconfig_ack(data)
            if ack is not None:
                acked = ack
    finally:
        s.close()
    if acked == 0x0202:
        return {'ok': True, 'ack': 'accepted'}
    if acked == 0x0200:
        return {'ok': False, 'ack': 'rejected', 'reason': 'camera rejected it (credentials or parameters)'}
    return {'ok': True, 'ack': 'sent', 'note': 'packet sent; no acknowledgement received — verify with Search'}


# ──────────────────────────────────────────────────────────────────────────
#  HTTP server: JSON API + static files
# ──────────────────────────────────────────────────────────────────────────
HERE = Path(__file__).resolve().parent
RE_IP = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
RE_MAC = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
MAX_BODY = 65536
ALLOWED_HOSTNAMES = ('127.0.0.1', 'localhost', '')


def _valid_ip(s):
    return isinstance(s, str) and bool(RE_IP.match(s)) and all(0 <= int(p) <= 255 for p in s.split('.'))


def _valid_mac(s):
    return isinstance(s, str) and bool(RE_MAC.match(s))


def _host_ok(headers):
    return headers.get('Host', '').split(':')[0] in ALLOWED_HOSTNAMES


def _origin_ok(headers):
    o = headers.get('Origin')
    if not o:
        return True
    try:
        return urlparse(o).hostname in ('127.0.0.1', 'localhost')
    except Exception:
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "PanaSetup/1.0"
    timeout = 15            # socket timeout: do not hang on a "lazy"/bogus Content-Length

    def log_message(self, *a):
        pass

    def _guard(self):
        """Protection against CSRF/DNS rebinding: only localhost Host and our own Origin."""
        if not _host_ok(self.headers) or not _origin_ok(self.headers):
            self._json({'error': 'forbidden (host/origin)'}, 403)
            return False
        return True

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        if n <= 0 or n > MAX_BODY:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode('utf-8'))
        except Exception:
            return {}

    def do_GET(self):
        if not self._guard():
            return
        path = urlparse(self.path).path
        if path in ('/', '/index.html'):
            return self._file('index.html', 'text/html; charset=utf-8')
        if path == '/api/interfaces':
            return self._json({'interfaces': interfaces()})
        self.send_error(404)

    def do_POST(self):
        if not self._guard():
            return
        if not self.headers.get('Content-Type', '').startswith('application/json'):
            return self._json({'error': 'Content-Type must be application/json'}, 415)
        if int(self.headers.get('Content-Length', 0) or 0) > MAX_BODY:
            return self._json({'error': 'request body too large'}, 413)
        path = urlparse(self.path).path
        b = self._read()
        try:
            if path == '/api/discover':
                return self._json({'cameras': discover(b.get('iface'), float(b.get('timeout', 2.5)))})
            if path == '/api/network':
                if not _valid_mac(b.get('mac', '')):
                    return self._json({'error': 'invalid camera MAC'}, 400)
                for k in ('ip', 'netmask', 'gateway'):
                    if not _valid_ip(b.get(k, '')):
                        return self._json({'error': f'invalid {k}'}, 400)
                d1, d2 = b.get('dns1') or '0.0.0.0', b.get('dns2') or '0.0.0.0'
                if not (_valid_ip(d1) and _valid_ip(d2)):
                    return self._json({'error': 'invalid DNS'}, 400)
                try:
                    port = int(b.get('port', 80))
                except (TypeError, ValueError):
                    return self._json({'error': 'invalid port'}, 400)
                if not 1 <= port <= 65535:
                    return self._json({'error': 'port out of range 1..65535'}, 400)
                r = set_network(b['mac'], b['ip'], b['netmask'], b['gateway'], d1, d2,
                                port, b.get('username'), b.get('password'), b.get('iface'))
                return self._json(r)
            if path == '/api/identify':
                if not _valid_mac(b.get('mac', '')):
                    return self._json({'error': 'invalid camera MAC'}, 400)
                cfg = LAST_SEEN.get(b.get('mac'))
                if not cfg:
                    return self._json({'ok': False, 'reason': 'run Search (Detect) first'}, 400)
                r = identify_via_json(cfg, b.get('iface'), b.get('username', ''), b.get('password', ''))
                return self._json(r)
        except Exception as e:
            return self._json({'error': str(e)}, 500)
        self.send_error(404)

    def _file(self, name, ctype):
        p = HERE / name
        if not p.exists():
            return self.send_error(404)
        data = p.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _arg_value(name):
    if name in sys.argv:
        i = sys.argv.index(name)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return None


def _watch_parent(pid):
    """Shut down the server when the parent application (.app) is closed by the user."""
    while True:
        time.sleep(1.0)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            os._exit(0)          # the application was closed → stop the server
        except OSError:
            pass                 # the process is alive (e.g. no permission to signal it)


def _watch_parent_ppid():
    """Shut down the server if the parent (application) died — even on Force Quit (ppid → 1)."""
    while True:
        time.sleep(1.0)
        if os.getppid() == 1:
            os._exit(0)


def main():
    host, port = '127.0.0.1', 8770
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f'http://{host}:{port}'
    print(f'PanaSetup → {url}   (Ctrl+C to quit)')
    watch = _arg_value('--watch-pid')
    if watch and watch.isdigit():
        threading.Thread(target=_watch_parent, args=(int(watch),), daemon=True).start()
    if '--watch-parent' in sys.argv:
        threading.Thread(target=_watch_parent_ppid, daemon=True).start()
    if '--no-open' not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print('\nbye')


if __name__ == '__main__':
    main()
