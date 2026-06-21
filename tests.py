#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PanaSetup codec self-test against REAL captured Panasonic packets.

The vectors come from the open-source reverse-engineering project
dPro-Software/PanasonicEasyIPsetupCore (test module, "Real packet peeped message")
and match the independent implementation bfranske/panasonic-ptz-ip-setup.

Run:  python3 tests.py     (exit code 0 = everything passed)
"""
import sys
import panasetup as P

# Real discovery request (sender MAC 00:1C:42:4B:BB:F8, IP 169.254.224.14)
DISCOVERY_VEC = [
    0, 1, 0, 42, 0, 13, 0, 0, 0, 0, 0, 0, 0, 28, 66, 75, 187, 248, 169, 254, 224, 14, 0, 0, 32,
    17, 30, 17, 35, 31, 30, 25, 19, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 240, 0, 38,
    0, 32, 0, 33, 0, 34, 0, 35, 0, 37, 0, 40, 0, 64, 0, 65, 0, 66, 0, 68, 0, 165, 0, 166, 0, 167,
    0, 168, 0, 173, 0, 179, 0, 180, 0, 183, 0, 184, 255, 255, 18, 33]

# Real response from camera AW-HE130 (IP 10.1.0.216, model CAM:HE130K, name AW-HE130)
RESPONSE_VEC = [
    0, 1, 1, 117, 0, 1, 168, 19, 116, 118, 168, 107, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 17,
    30, 17, 35, 31, 30, 25, 19, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 0, 1,
    0, 1, 0, 0, 32, 0, 4, 10, 1, 0, 216, 0, 33, 0, 4, 255, 255, 255, 0, 0, 34, 0, 4, 10, 1, 0, 1,
    0, 35, 0, 8, 10, 1, 0, 250, 10, 1, 0, 251, 0, 37, 0, 2, 0, 80, 0, 64, 0, 16, 254, 128, 0, 0,
    0, 0, 0, 0, 170, 19, 116, 255, 254, 118, 168, 107, 0, 65, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 66, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 68, 0, 2, 0, 80, 0, 69, 0, 2, 0, 64, 0, 160, 0, 4, 10, 1,
    0, 216, 0, 161, 0, 4, 255, 255, 255, 0, 0, 162, 0, 4, 10, 1, 0, 1, 0, 163, 0, 8, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 164, 0, 4, 127, 255, 255, 255, 0, 166, 0, 1, 146, 0, 167, 0, 16, 65, 87, 45,
    72, 69, 49, 51, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0, 168, 0, 16, 67, 65, 77, 58, 72, 69, 49, 51, 48,
    75, 0, 0, 0, 0, 0, 0, 0, 169, 0, 16, 48, 50, 46, 48, 48, 48, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    170, 0, 16, 48, 46, 48, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 177, 0, 40, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 178, 0, 40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 180, 0, 2, 0, 0, 0, 181, 0, 1, 0, 0,
    182, 0, 1, 146, 255, 255, 47, 26]

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


print("PanaSetup codec self-test")

# 1) Checksum reproduces the real captured packets
def cks(v):
    return ((sum(v[:-2]) & 0xFFFF) + 1) & 0xFFFF
check("checksum reproduces discovery trailer", cks(DISCOVERY_VEC) == (DISCOVERY_VEC[-2] << 8) | DISCOVERY_VEC[-1])
check("checksum reproduces response trailer", cks(RESPONSE_VEC) == (RESPONSE_VEC[-2] << 8) | RESPONSE_VEC[-1])

# 2) Building the discovery request = the real packet byte-for-byte
built = P.build_discovery_request([0x00, 0x1C, 0x42, 0x4B, 0xBB, 0xF8], [0xA9, 0xFE, 0xE0, 0x0E])
check("build_discovery_request == captured packet", built == bytes(DISCOVERY_VEC))

# 3) Parsing the camera response
cfg = P.parse_announcement(bytes(RESPONSE_VEC))
check("parse: not None", cfg is not None)
if cfg:
    check("parse ip == 10.1.0.216", cfg['ip'] == "10.1.0.216")
    check("parse netmask == 255.255.255.0", cfg['netmask'] == "255.255.255.0")
    check("parse gateway == 10.1.0.1", cfg['gateway'] == "10.1.0.1")
    check("parse dns1 == 10.1.0.250", cfg['dns1'] == "10.1.0.250")
    check("parse dns2 == 10.1.0.251", cfg['dns2'] == "10.1.0.251")
    check("parse port == 80", cfg['port'] == 80)
    # Field 167 = "AW-HE130" (model number -> Model column), field 168 = "CAM:HE130K"
    check("parse model == AW-HE130", cfg['model'] == "AW-HE130")
    check("parse name == CAM:HE130K", cfg['name'] == "CAM:HE130K")
    check("parse firmware == 02.0000", cfg['firmware'] == "02.0000")
    check("parse mac == a8:13:74:76:a8:6b", cfg['mac_str'] == "a8:13:74:76:a8:6b")

# 4) Smoke test for changing settings: correct size/trailer/checksum + IP inside
if cfg:
    pkt = P.build_reconfiguration_request(
        cfg, P.ip_bytes("192.168.0.50"), P.ip_bytes("255.255.255.0"),
        P.ip_bytes("192.168.0.1"), P.ip_bytes("0.0.0.0"), P.ip_bytes("0.0.0.0"),
        80, P.DUMMY_MAC, P.ip_bytes("192.168.0.10"), username="admin", password="pass")
    check("reconfig: valid trailer+checksum", P._valid_trailer(pkt))
    check("reconfig: header length field correct", ((pkt[2] << 8) | pkt[3]) == len(pkt) - 52)
    check("reconfig: contains target IP 192.168.0.50", bytes([192, 168, 0, 50]) in pkt)
    check("reconfig: contains username TLV", bytes([0, P.F_USER]) in pkt and b"admin\x00" in pkt)

# 5) JSON channel: packet format and body round-trip
jp = P._json_packet({"app_info": {"app_operation": "Lookup", "app_version": "1.5.6"}})
check("json: trailer marker 0xFFFF present", jp[-4:-2] == b'\xff\xff')
check("json: checksum valid", P._valid_trailer(jp))
check("json: trailing-comma pseudo-json", b'"app_version":"1.5.6",}' in jp)
back = P._json_body(jp)
check("json: body round-trips", back and back['app_info']['app_operation'] == 'Lookup')

n_fail = sum(1 for _, ok in results if not ok)
print(f"\n{'ALL PASS' if n_fail == 0 else str(n_fail) + ' FAILED'}  ({len(results)} checks)")
sys.exit(1 if n_fail else 0)
