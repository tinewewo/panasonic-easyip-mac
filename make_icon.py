#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Draws the PanaSetup icon without third-party libraries: a dark squircle + camera lens
with network waves (camera discovery). Renders the PNG pixel by pixel, then sips+iconutil → .icns.

Run:  python3 make_icon.py        → PanaSetup.icns (+ PanaSetup_icon_1024.png)
"""
import math
import os
import struct
import subprocess
import sys
import zlib

RES = int(sys.argv[1]) if len(sys.argv) > 1 else 1024
HERE = os.path.dirname(os.path.abspath(__file__))


def clamp(v):
    return 0.0 if v < 0 else (1.0 if v > 1 else v)


def lerp(a, b, t):
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)


def over(base, col, cov):
    if cov <= 0:
        return base
    if cov >= 1:
        return col
    return (col[0] * cov + base[0] * (1 - cov),
            col[1] * cov + base[1] * (1 - cov),
            col[2] * cov + base[2] * (1 - cov))


# palette (to match the UI)
BG_TOP = (0.11, 0.15, 0.23)
BG_BOT = (0.035, 0.05, 0.08)
GLOW = (0.16, 0.40, 0.85)
ACCENT = (0.23, 0.51, 0.96)
GLASS_C = (0.17, 0.32, 0.58)
GLASS_E = (0.04, 0.08, 0.18)
BEZEL = (0.085, 0.11, 0.16)
WHITE = (1.0, 1.0, 1.0)


def render(res):
    s = res / 1024.0
    cx = 512 * s
    cyS = 512 * s          # squircle center
    cyL = 556 * s          # lens center (slightly lower — room for the waves on top)
    a = 455 * s            # squircle "radius"
    aa = 1.3 * s
    n = 5.0
    rGlass = 158 * s
    rBezel = 206 * s
    rRing = 250 * s
    arcs = [(312 * s, 0.85), (374 * s, 0.60), (436 * s, 0.42)]
    hw = 15 * s
    cone = 0.96           # ~55°
    coneSoft = 0.20
    spx, spy, spr = cx - 54 * s, cyL - 64 * s, 120 * s   # glass highlight

    buf = bytearray(res * res * 4)
    i = 0
    for y in range(res):
        dyS = y - cyS
        t_bg = y / res
        base_bg = lerp(BG_TOP, BG_BOT, t_bg)
        dyL = y - cyL
        for x in range(res):
            dxS = x - cx
            rn = (abs(dxS / a) ** n + abs(dyS / a) ** n) ** (1.0 / n)
            sq = clamp((1 - rn) * a / aa + 0.5)
            if sq <= 0.003:
                i += 4
                continue
            dxL = x - cx
            dl = math.hypot(dxL, dyL)

            # background + a soft glow behind the lens
            col = base_bg
            glow = clamp(1 - dl / (560 * s)) ** 2 * 0.45
            if glow > 0:
                col = over(col, GLOW, glow)

            # lens
            if dl < rRing + 3 * s:
                # outer ring (accent), brighter at the top
                ring = clamp((rRing - dl) / aa + 0.5) * clamp((dl - rBezel) / aa + 0.5)
                if ring > 0:
                    f = clamp(0.55 + 0.55 * ((cyL - y) / rRing))
                    col = over(col, (ACCENT[0] * f, ACCENT[1] * f, ACCENT[2] * f), ring)
                # bezel
                bez = clamp((rBezel - dl) / aa + 0.5) * clamp((dl - rGlass) / aa + 0.5)
                if bez > 0:
                    col = over(col, BEZEL, bez)
                # glass
                gcov = clamp((rGlass - dl) / aa + 0.5)
                if gcov > 0:
                    tg = clamp(dl / rGlass)
                    glass = lerp(GLASS_C, GLASS_E, tg * tg)
                    col = over(col, glass, gcov)
                    # highlight
                    ds = math.hypot(x - spx, y - spy)
                    spec = clamp(1 - ds / spr) ** 2 * 0.55
                    if spec > 0:
                        col = over(col, WHITE, spec * gcov)
                    # small bright catchlight
                    dc = math.hypot(x - (cx + 44 * s), y - (cyL + 34 * s))
                    cat = clamp(1 - dc / (26 * s)) ** 2 * 0.5
                    if cat > 0:
                        col = over(col, (0.7, 0.85, 1.0), cat * gcov)

            # network waves (upper cone)
            elif 290 * s < dl < 452 * s:
                for Rb, al in arcs:
                    band = clamp((hw - abs(dl - Rb)) / aa + 0.5)
                    if band > 0:
                        phi = math.atan2(dxL, cyL - y)   # 0 = straight up
                        cc = clamp((cone - abs(phi)) / coneSoft + 0.5)
                        cov = band * cc * al
                        if cov > 0:
                            col = over(col, ACCENT, cov)

            r = int(clamp(col[0]) * 255 + 0.5)
            g = int(clamp(col[1]) * 255 + 0.5)
            b = int(clamp(col[2]) * 255 + 0.5)
            a8 = int(sq * 255 + 0.5)
            buf[i] = r; buf[i + 1] = g; buf[i + 2] = b; buf[i + 3] = a8
            i += 4
    return buf


def write_png(path, w, h, rgba):
    def chunk(typ, data):
        return (struct.pack('>I', len(data)) + typ + data +
                struct.pack('>I', zlib.crc32(typ + data) & 0xffffffff))
    ihdr = struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0)
    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw += rgba[y * stride:(y + 1) * stride]
    with open(path, 'wb') as f:
        f.write(b'\x89PNG\r\n\x1a\n')
        f.write(chunk(b'IHDR', ihdr))
        f.write(chunk(b'IDAT', zlib.compress(bytes(raw), 9)))
        f.write(chunk(b'IEND', b''))


def main():
    png = os.path.join(HERE, 'PanaSetup_icon_%d.png' % RES)
    print('rendering %dx%d…' % (RES, RES))
    write_png(png, RES, RES, render(RES))
    print('wrote', png)

    # build the .icns (needs sips + iconutil — both ship with macOS)
    iconset = os.path.join(HERE, 'PanaSetup.iconset')
    os.makedirs(iconset, exist_ok=True)
    sizes = [(16, ''), (16, '@2x'), (32, ''), (32, '@2x'),
             (128, ''), (128, '@2x'), (256, ''), (256, '@2x'), (512, ''), (512, '@2x')]
    for base, suf in sizes:
        px = base * (2 if suf else 1)
        out = os.path.join(iconset, 'icon_%dx%d%s.png' % (base, base, suf))
        subprocess.run(['sips', '-z', str(px), str(px), png, '--out', out],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    icns = os.path.join(HERE, 'PanaSetup.icns')
    subprocess.run(['iconutil', '-c', 'icns', iconset, '-o', icns], check=True)
    print('wrote', icns)


if __name__ == '__main__':
    main()
