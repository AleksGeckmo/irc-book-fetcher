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
- **IRC hardening & credential protection:**
  - Strips CR/LF/NUL control characters on outbound commands, strips mIRC color/formatting (`\x02`–`\x1f`, `\x04` hex colors), Unicode BiDi overrides, and zero-width characters from incoming text, and renders all untrusted IRC topics, alerts, and notices strictly as plain text (zero HTML/link injection).
  - Rate-limits and truncates `CTCP VERSION` & `CTCP PING` replies, clamps server/bot backoff durations (`5–300s`) to prevent DoS lockouts, and stops auto-rejoin on `KICK`/`BAN`/`+i`/`+R` blocks.
  - Optional `NickServ IDENTIFY` credentials (off by default) are encrypted locally with Windows DPAPI (`CryptProtectData`, scoped to the current Windows user account), never stored in plaintext in `config.json`, and strictly redacted from all logs and UI events.

## What Is Not Protected (Threat Model Assumptions)
- **Unsigned release binary:** `IRCBookFetcher.exe` is not code-signed. Verify its SHA-256 against `SHA256SUMS.txt` on the Release page, inspect the GitHub Actions workflow, or run directly from source (`python src/app.py`).
- **Self-signed IRC TLS certificates:** IRCHighWay uses a self-signed cert, so certificate verification is disabled on that preset (still encrypted, but vulnerable to active MITM on untrusted paths). New custom presets default to certificate verification **on**.
- **OS DNS resolution:** If your VPN client is misconfigured and does not tunnel DNS, hostname lookups for IRC servers can leak outside the VPN. DCC transfers use raw IPv4 addresses and do not trigger DNS lookups.
- **`Any interface` mode (dangerous):** Disables VPN IP-leak protection entirely and exposes your real IP address to IRC servers and file bots. Only use this mode if you fully understand the risks (it requires explicit confirmation in Settings and displays an amber `No VPN Lock` indicator).
- **Optional update check:** When enabled, the launch/manual update check binds directly to your VPN IP (`source_address`) and only queries public `api.github.com` (never IRC). It does not run the Mullvad exit-IP check beforehand.
- **Downloaded file contents:** Treat files from third-party IRC bots as untrusted and open them in a standard e-reader or sandboxed viewer.

## Reporting a Vulnerability
Please open a private security advisory (GitHub Security Advisories) or avoid posting active exploit payloads publicly. Include steps to reproduce and the version/commit tested.
