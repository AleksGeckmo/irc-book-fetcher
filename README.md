<div align="center">

# IRC Book Fetcher

**Streamlines the tedious, multi-step IRC workflow for public-domain and open-license ebooks into a simple, one-click desktop app — with built-in VPN IP-leak protection and randomized identities.**

[![Build & Test](https://github.com/AleksGeckmo/irc-book-fetcher/actions/workflows/build.yml/badge.svg)](https://github.com/AleksGeckmo/irc-book-fetcher/actions/workflows/build.yml)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-2b2b33?style=flat)
[![Downloads](https://img.shields.io/github/downloads/AleksGeckmo/irc-book-fetcher/total?style=flat&color=2b2b33)](https://github.com/AleksGeckmo/irc-book-fetcher/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-4ade80?style=flat)](LICENSE)
![AI-Built with Google Gemini](https://img.shields.io/badge/AI--Built-Google%20Gemini%20%2F%20Antigravity-f59e0b?style=flat)

<br>

</div>

> [!IMPORTANT]
> **AI-Generated Software Disclosure:** This project was built primarily with **Google Gemini (Antigravity)** under human direction, design review, and live testing. Automated unit/security tests and Windows `.exe` release binaries are built transparently via GitHub Actions. Always review code you run on your own machine.

<div align="center">

<img src="docs/screenshot.png" alt="IRC Book Fetcher screenshot" width="100%">

</div>

---

## Why This Exists

If you've never used IRC before, **think of IRC book channels like a Discord server full of file bots.** Normally, using a traditional general-purpose IRC client, you'd join a channel, post a search command (`@search`) in public chat, wait for a search bot to DM you a `.zip` file containing a plain-text list of matches, unzip and read through raw bot filenames, and then message the exact `!BotName` trigger back to the right bot one by one for each book you want.

**IRC Book Fetcher streamlines that entire process into one search bar.** Type a title or author, get a clean searchable table with duplicates grouped across bots, check the public-domain or open-license books you want, and hit download — while respecting polite cooldowns between requests.

> [!NOTE]
> **Intended Use:** This utility is a general-purpose IRC/DCC client intended strictly for **public-domain, open-source, open-license**, and legally authorized personal-collection ebooks. It does not host, index, or distribute any files.

---

## Safety & Privacy

- **VPN IP-Leak Protection (qBittorrent-style):** Automatically locks all IRC and DCC traffic to your VPN network adapter (Mullvad, ProtonVPN, WireGuard, IVPN, NordLynx, OpenVPN, and more). If your VPN drops, in-flight transfers cancel immediately and traffic stops with zero fallback — so your real IP isn't exposed as long as you're on a VPN. Includes an optional Mullvad Split-Tunneling check. *(Warning: switching to `Any interface` is **dangerous** — it disables IP-leak protection and exposes your real IP to IRC servers and bots. Only use it if you fully understand the risks.)*
- **Randomized IRC Identity:** Generates a fresh, natural-looking nickname, username, realname, and client version on every launch so you aren't reusing the same identity across sessions. *(Can be toggled off in Settings if you prefer a custom nick.)*
- **Safe File Handling:** Blocks dangerous executable and script extensions from bots (`.exe`, `.bat`, `.ps1`, `.vbs`, `.msi`, etc.), protects against ZIP bombs and malformed DCC redirects, sanitizes filenames, and opens zero listening ports on your PC.

---

## Quick Start

1. **Connect your VPN.**
2. **Download `IRCBookFetcher.exe`** from [**Releases**](https://github.com/AleksGeckmo/irc-book-fetcher/releases/latest) — no Python or build step required.
3. **Search for public-domain or open-license books, pick your titles, and click Download Selected.**

> [!NOTE]
> Because `IRCBookFetcher.exe` is unsigned, Windows SmartScreen may show a *"Windows protected your PC"* prompt (`More info → Run anyway`). Every release executable is built transparently from tagged commits via [`.github/workflows/build.yml`](.github/workflows/build.yml) — or you can run directly from source below.

### Updating

- Settings, saved channels, and history are stored in **`%LOCALAPPDATA%\IRCBookFetcher`**, so downloading a newer `IRCBookFetcher.exe` and replacing your old copy keeps everything intact (existing files next to the `.exe` migrate automatically on first launch).
- Want everything in one folder? Toggle **Portable Mode** in **Settings** (it migrates your data automatically and explains the trade-offs).
- The app checks GitHub Releases once on launch over your bound VPN interface (toggleable in **Settings**) and shows a clickable button in the bottom-left corner with **What's Changed** notes and a direct `.exe` download button.

### Works Out of the Box

Pre-configured with **IRCHighWay `#ebooks`** and **Undernet `#bookz`**. You can also add any other trigger-bot IRC channel or network using **Channels…**.

- Groups duplicate copies across bots and automatically falls back to alternate bots if the primary one is offline or busy (toggleable in **Settings**). Right-click any row to switch bots manually or deprioritize broken/Reverse-DCC-only bots.
- **Toggleable quality-of-life options:** Marks previously downloaded books with `✓` using a local log (survives **Clear Finished**, zero disk scanning), offers a 1-click button to retry searches on your alternate saved channel, supports clean `Author - Title.ext` filenames and optional `Author/` subfolders, flashes the taskbar when a queue finishes, and includes a SHA-256 verifier in the Update dialog.
- **Good-citizen IRC etiquette:** Surfaces live channel topics (collapsible/dismissible banner), server MOTDs, op announcements, and ChanServ/NickServ/server notices in a dedicated **Notices** tab with an unread badge; stops auto-rejoin on `KICK`/`BAN` with the exact op/server reason; respects server/bot rate-limit backoff automatically; sends clean `PART`/`QUIT` messages; and includes optional Windows DPAPI-encrypted `NickServ IDENTIFY` support (off by default) for `+R` channels.
- Downloads one book at a time with a polite cooldown between requests.
- Includes **Light & Dark themes** (toggle anytime from the top-right corner).
- Saves files to `Downloads\Books` by default (changeable in **Settings**).

### Keyboard Shortcuts

| Action | Shortcut |
| --- | --- |
| Focus Search | `Ctrl+L` |
| Focus Filter | `Ctrl+F` |
| Clear selection | `Escape` |
| Toggle row selection | `Space` |

---

## AI Disclosure & Contributions

- **Human maintainer ([AleksGeckmo](https://github.com/AleksGeckmo)):** Concept, direction, UX decisions, real-world testing on IRCHighWay `#ebooks` and Undernet `#bookz`, security review requests, and releases.
- **Google Gemini (Antigravity):** Code generation, IRC/DCC engine, desktop app, automated tests, security audits, and documentation.
- **Transparency:** Shared **as-is** under the [MIT License](LICENSE). Release executables are compiled transparently from tagged commits via [`.github/workflows/build.yml`](.github/workflows/build.yml).

---

## Run from Source

Requires Python 3.10+ on Windows (only needed if you don't want the `.exe`).

```powershell
pip install -r requirements.txt
python src\app.py
python -m unittest discover -s tests -v
```

For full security details and threat model, see [SECURITY.md](SECURITY.md).
