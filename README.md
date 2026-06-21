<p align="center">
  <img src="PanaSetup_icon_1024.png" width="120" alt="PanaSetup icon">
</p>

<h1 align="center">PanaSetup</h1>

<p align="center">
  <em>Panasonic “Easy IP Setup” for macOS — discover PTZ/broadcast cameras on your LAN and open their web UI, from a browser.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-11%2B-black?logo=apple" alt="macOS">
  <img src="https://img.shields.io/badge/Python-3%20(stdlib)-blue?logo=python&logoColor=white" alt="Python 3">
  <img src="https://img.shields.io/badge/License-GPL--3.0-green" alt="License: GPL-3.0">
  <img src="https://img.shields.io/badge/deps-none-brightgreen" alt="No dependencies">
</p>

---

An open, browser-based alternative to Panasonic's Windows-only **“EasyIP Setup Tool Plus.”**
A tiny pure-Python 3 backend handles the UDP that browsers can't, and the UI is a plain web page.
A small native Cocoa launcher wraps it into a double-clickable `.app`. **Zero third-party dependencies.**

## Features

| Function | Status |
|---|---|
| **Detect / Camera List** — broadcast discovery of Panasonic cameras | ✅ verified on a live AW-UE160 |
| **Web GUI** — open a camera's web page | ✅ |

> **Network Settings** (change IP / mask / gateway / DNS / port) and **Identify** are implemented in the
> protocol layer — the `/api/network` and `/api/identify` endpoints in `panasetup.py`, with the codec verified
> against real captured packets — but are not wired into the default UI. Re-add the buttons in `index.html` if you want them.

## Requirements

- **macOS** (Apple Silicon or Intel).
- **Python 3** — already included with macOS; nothing to install to *run*.
- To **build the `.app`**: Xcode Command Line Tools (`clang`) — `xcode-select --install`.

## Run

### Build the app (recommended)

```sh
./build-app.sh        # → PanaSetup.app  (built next to the sources)
```

Double-click **`PanaSetup.app`**: it starts the server and opens your browser — **no terminal, no dialog windows**.
To stop it, just **quit the app** (**Cmd-Q**, or right-click the Dock icon → **Quit**); the server shuts itself down.
The Python files are baked inside the bundle, so the `.app` is self-contained — drag it to the Dock or to `/Applications`.

### Or run from the terminal

```sh
python3 panasetup.py
```

Opens `http://127.0.0.1:8770` (the server listens on **localhost only**).

**Usage:** by default it searches **all interfaces** — just click **Search**. Each discovered camera row has a **Web GUI** button.

## First launch (Gatekeeper)

The app is **unsigned**, so the first time you open it (especially after downloading) macOS may block it as coming from an
**“unidentified developer.”** To open it: **right-click the app → Open → Open**, or go to
**System Settings → Privacy & Security → “Open Anyway.”** After that it launches normally.

## How it works (protocol)

Classic Panasonic “Easy IP Setup” — UDP broadcast within a single L2 segment (it does not cross a router):

- **Discovery:** broadcast request to `255.255.255.255:10670`; camera replies arrive on `:10669`. TLV-encoded
  response carries IP / mask / gateway / DNS / port / model / name.
- **Network settings:** a binary TLV datagram on `:10669` / `:10670`, addressed by the camera's MAC, with optional
  username/password TLVs. The 2-byte trailer is a **computed** checksum `(Σ bytes + 1) & 0xFFFF`, so it works for any
  configuration (not just one captured packet).
- **Identify:** a JSON channel on `:10672` / `:10671` with an MD5 challenge-response and `client_appeal:"on"` (experimental).

### Verify the codec

The packet builder/parser is validated **byte-for-byte** against real captured packets:

```sh
python3 tests.py      # 22 checks; exit 0 = all good
```

## Caveats (honest)

- **Same L2 segment.** Camera and Mac must share a broadcast domain (this is inherent to the protocol).
- **20-minute window.** Changing settings / Identify only work for the first **20 minutes** after the camera powers on,
  unless its `Easy IP Setup accommodate period` is set to `Unlimited`. Plain **discovery is not time-limited.**
- **Admin account on newer cameras.** On the AW-UE160 the network function is inert until an initial administrator
  account is registered; changing settings then requires those credentials.
- **Identify is experimental.** The exact command isn't officially published; the implemented JSON `client_appeal:on`
  path is documented but not pcap-confirmed across models. Use **Web GUI** to locate a camera if it doesn't blink.
  To reverse it precisely for a specific model, capture the official tool:
  `sudo tcpdump -i en0 -w identify.pcap 'udp and (port 10669 or 10670 or 10671 or 10672)'` — PRs welcome.
- **Changing the IP is irreversible-ish.** The camera moves to the new address; re-discover to confirm.

## Building the icon

The icon (`PanaSetup.icns`) is generated with **no third-party libraries** — pixel-by-pixel rendering plus the system
`sips` / `iconutil`:

```sh
python3 make_icon.py
```

`build-app.sh` picks up `PanaSetup.icns` automatically.

## Credits

This is an **independent re-implementation** of the Panasonic “Easy IP Setup” protocol. The protocol details and test
data were derived from two open-source reverse-engineering projects — huge thanks to their authors:

- **[dPro-Software/PanasonicEasyIPsetupCore](https://github.com/dPro-Software/PanasonicEasyIPsetupCore)** (Swift) —
  discovery / reconfiguration byte templates and the captured test vectors embedded in `tests.py`.
- **[bfranske/panasonic-ptz-ip-setup](https://github.com/bfranske/panasonic-ptz-ip-setup)** (Python, GPL-3.0) —
  the authenticated JSON channel (network config / Identify) and protocol cross-validation.

## License

**GPL-3.0** — see [LICENSE](LICENSE). Chosen for compatibility with the GPL-3.0 reverse-engineering work this builds on.

## Disclaimer

Not affiliated with, authorized by, or endorsed by Panasonic. **“Panasonic,” “AW-UE160,” “AW-RP150,” and “Easy IP Setup”**
are trademarks of Panasonic Holdings Corporation, used here only for identification and interoperability. Provided “as is,”
with no warranty. Changing a camera's network settings can make it unreachable — use at your own risk.
