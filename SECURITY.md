# Security Policy

## Scope & Maintenance
IRC Book Fetcher is an open-source personal utility shared **as-is** under the MIT License with no formal SLA. Security fixes and dependency rebuilds are provided on a best-effort basis.

## Security Model
- **Zero listening ports:** No local HTTP server, WebView, or inbound DCC listening ports.
- **qBittorrent-style interface binding:** Outbound IRC and DCC sockets bind strictly to your chosen network interface IPv4 (`local_addr=(bind_ip, 0)`), failing closed if the interface disconnects.
- **DNS behavior:** Like qBittorrent, TCP socket binding controls outbound TCP traffic while IRC hostname resolution uses the OS DNS resolver (protected by your VPN client's system DNS tunnel). DCC transfers connect directly to raw IPv4 addresses with zero DNS lookups.
- **Optional Mullvad exit-IP leak guard:** When bound to a Mullvad adapter and enabled in Settings, verifies `https://am.i.mullvad.net/json` (`mullvad_exit_ip == true`) before connecting to IRC to catch Windows Split Tunneling exclusions.
- **DCC & archive hardening:**
  - Rejects Reverse/Passive DCC (`port == 0`), invalid ports, and private/loopback/link-local/reserved/CGNAT (`100.64.0.0/10`) DCC IPs.
  - Blocks executable and script extensions (`.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.msi`, `.scr`, `.lnk`, `.hta`, `.dll`, etc.).
  - Enforces ZIP bomb & transfer size limits (`20 MB` decompressed search list, `25 MB` search DCC, `512 MB` single-book ZIP extract, `1 GB` book DCC).
  - Sanitizes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`), caps filename lengths, strips traversal paths, and verifies destination containment.
- **IRC hardening:** Strips CR/LF/NUL control characters on outbound commands, strips mIRC formatting codes in notices, and rate-limits/truncates `CTCP VERSION` & `CTCP PING` replies.

## Reporting a Vulnerability
Please open a private security advisory (GitHub Security Advisories) or avoid posting active exploit payloads publicly. Include steps to reproduce and the version/commit tested.
