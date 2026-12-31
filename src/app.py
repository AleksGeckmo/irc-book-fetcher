"""IRC Book Fetcher — Modern Native Qt 6 Desktop Application.

Built with PySide6 (Qt 6) talking directly to the in-process asyncio IRC/DCC
worker and SQLite catalog. Zero browser, zero local HTTP server, zero ports.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
from datetime import datetime
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import webbrowser

from PySide6.QtCore import QObject, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QIcon, QKeySequence, QLinearGradient, QPainter, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from etiquette import dpapi_protect, sanitize_irc_text
from irc_dcc import BookFetcherEngine, _sanitize_custom_nick, _sanitize_channel
from parser import deduplicate_entries, reparse_entry
from storage import CatalogStore
from vpn_gate import (
    INTERFACE_ANY,
    INTERFACE_AUTO_VPN,
    clear_exit_ip_cache,
    list_network_interfaces,
    resolve_network_interface,
)

APP_VERSION = "1.1.0"
GITHUB_REPO_PREFIX = "https://github.com/AleksGeckmo/irc-book-fetcher/"
GITHUB_RELEASES_URL = "https://github.com/AleksGeckmo/irc-book-fetcher/releases/latest"

RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def _resolve_data_dir(
    *,
    frozen: Optional[bool] = None,
    exe_dir: Optional[Path] = None,
    local_app_data: Optional[Path] = None,
) -> Path:
    """Keep config.json & catalog.db in %LOCALAPPDATA%\\IRCBookFetcher for frozen builds.

    Automatically migrates existing config.json/catalog.db from next to the .exe
    on first run. Users who create an empty `portable.txt` next to the .exe keep
    portable storage.
    """
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else bool(frozen)
    if not is_frozen:
        return Path(__file__).resolve().parent.parent

    app_dir = exe_dir if exe_dir is not None else Path(sys.executable).resolve().parent
    if (app_dir / "portable.txt").exists():
        probe = app_dir / ".write_test"
        try:
            probe.write_text("", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return app_dir
        except OSError:
            pass

    base_root = local_app_data if local_app_data is not None else Path(os.environ.get("LOCALAPPDATA") or Path.home())
    target = base_root / "IRCBookFetcher"
    target.mkdir(parents=True, exist_ok=True)
    for fname in ("config.json", "catalog.db", "catalog.db-wal", "catalog.db-shm"):
        src = app_dir / fname
        dst = target / fname
        if src.exists() and not dst.exists():
            try:
                shutil.copy2(src, dst)
            except OSError:
                pass
    return target


def _atomic_write_json(path: Path, payload: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _connect_ipv4_tls(host: str, port: int, bind_ip: Optional[str], timeout: float) -> Tuple[socket.socket, ssl.SSLSocket]:
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"Could not resolve IPv4 address for {host}")
    target_ip = infos[0][4][0]
    conn_kwargs: Dict[str, Any] = {"timeout": timeout}
    if bind_ip:
        conn_kwargs["source_address"] = (bind_ip, 0)
    sock = socket.create_connection((target_ip, port), **conn_kwargs)
    ctx = ssl.create_default_context()
    ss = ctx.wrap_socket(sock, server_hostname=host)
    ss.settimeout(timeout)
    return sock, ss


def _parse_semver(tag: str) -> Optional[Tuple[int, ...]]:
    m = re.match(r"^\s*v?(\d+(?:\.\d+){1,3})", str(tag or ""))
    if not m:
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def is_newer_version(latest_tag: str, current_version: str = APP_VERSION) -> bool:
    latest = _parse_semver(latest_tag)
    current = _parse_semver(current_version)
    if not latest or not current:
        return False
    width = max(len(latest), len(current))
    latest_p = latest + (0,) * (width - len(latest))
    current_p = current + (0,) * (width - len(current))
    return latest_p > current_p


def fetch_latest_release(bind_ip: Optional[str], timeout: float = 5.0) -> dict:
    """Query GitHub Releases API once over bind_ip (VPN-safe, AF_INET) and return structured status."""
    sock = None
    try:
        sock, ss = _connect_ipv4_tls("api.github.com", 443, bind_ip, timeout)
        with ss:
            ss.sendall(
                b"GET /repos/AleksGeckmo/irc-book-fetcher/releases/latest HTTP/1.0\r\n"
                b"Host: api.github.com\r\n"
                b"User-Agent: IRCBookFetcher\r\n"
                b"Accept: application/vnd.github+json\r\n"
                b"Connection: close\r\n\r\n"
            )
            chunks: List[bytes] = []
            total = 0
            while True:
                data = ss.recv(4096)
                if not data:
                    break
                total += len(data)
                if total > 131072:
                    return {"status": "error", "error": "Response exceeded safe size limit."}
                chunks.append(data)
        raw = b"".join(chunks)
        if b"\r\n\r\n" not in raw:
            return {"status": "error", "error": "Invalid HTTP response from GitHub."}
        header_bytes, body_bytes = raw.split(b"\r\n\r\n", 1)
        status_line = header_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            return {"status": "error", "error": f"GitHub API returned: {status_line}"}
        payload = json.loads(body_bytes.decode("utf-8", errors="replace"))
        tag = str(payload.get("tag_name", "")).strip()
        if not tag:
            return {"status": "error", "error": "Release tag missing in GitHub response."}
        if not is_newer_version(tag, APP_VERSION):
            return {"status": "up_to_date", "tag_name": tag}
        raw_html_url = str(payload.get("html_url") or "")
        html_url = raw_html_url if raw_html_url.startswith(GITHUB_REPO_PREFIX) else GITHUB_RELEASES_URL
        exe_url = ""
        sha_url = ""
        for asset in payload.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            aname = str(asset.get("name", "")).lower()
            cand = str(asset.get("browser_download_url") or "")
            safe_cand = cand if cand.startswith(GITHUB_REPO_PREFIX) else ""
            if aname == "ircbookfetcher.exe":
                exe_url = safe_cand
            elif aname == "sha256sums.txt":
                sha_url = safe_cand
        return {
            "status": "update",
            "tag_name": tag,
            "html_url": html_url,
            "name": str(payload.get("name") or tag),
            "body": str(payload.get("body") or ""),
            "exe_url": exe_url,
            "sha_url": sha_url,
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc).strip() or type(exc).__name__}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def fetch_sha256_expected(sha_url: str, bind_ip: Optional[str], timeout: float = 6.0) -> Optional[str]:
    """Fetch SHA256SUMS.txt over bind_ip (following GitHub redirects) and extract exe hash."""
    if not sha_url.startswith(GITHUB_REPO_PREFIX):
        return None
    from urllib.parse import urlsplit

    allowed_hosts = {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
    cur_url = sha_url
    for _ in range(3):
        parsed = urlsplit(cur_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in allowed_hosts:
            return None
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        sock = None
        try:
            sock, ss = _connect_ipv4_tls(host, 443, bind_ip, timeout)
            with ss:
                req = (
                    f"GET {path} HTTP/1.0\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: IRCBookFetcher\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii", errors="ignore")
                ss.sendall(req)
                chunks: List[bytes] = []
                total = 0
                while True:
                    data = ss.recv(4096)
                    if not data:
                        break
                    total += len(data)
                    if total > 16384:
                        return None
                    chunks.append(data)
        except Exception:
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        raw = b"".join(chunks)
        if b"\r\n\r\n" not in raw:
            return None
        hdr_bytes, body_bytes = raw.split(b"\r\n\r\n", 1)
        hdr_lines = hdr_bytes.decode("ascii", errors="replace").split("\r\n")
        parts = hdr_lines[0].split()
        code = parts[1] if len(parts) >= 2 else ""
        if code in ("301", "302", "303", "307", "308"):
            loc = ""
            for hl in hdr_lines[1:]:
                if hl.lower().startswith("location:"):
                    loc = hl.split(":", 1)[1].strip()
                    break
            if not loc:
                return None
            cur_url = loc
            continue
        if code != "200":
            return None
        text = body_bytes.decode("utf-8", errors="replace")
        for line in text.splitlines():
            if "ircbookfetcher.exe" in line.lower():
                m = re.match(r"^\s*([0-9a-fA-F]{64})\b", line)
                if m:
                    return m.group(1).lower()
        return None
    return None


def check_latest_release(bind_ip: Optional[str], timeout: float = 5.0) -> Optional[dict]:
    """Query GitHub Releases API once over bind_ip (VPN-safe, silent on failure)."""
    res = fetch_latest_release(bind_ip, timeout=timeout)
    return res if res.get("status") == "update" else None


def _set_portable_mode(
    enable: bool,
    *,
    exe_dir: Path,
    local_app_data: Path,
) -> Tuple[bool, str]:
    """Toggle portable.txt and copy config.json / catalog.db between exe_dir and %LOCALAPPDATA%."""
    marker = exe_dir / "portable.txt"
    local_dir = local_app_data / "IRCBookFetcher"
    if enable:
        probe = exe_dir / ".write_test"
        try:
            probe.write_text("", encoding="utf-8")
            probe.unlink(missing_ok=True)
        except OSError as exc:
            return False, f"Cannot enable Portable Mode because the app folder is read-only: {exc}"
        try:
            for fname in ("config.json", "catalog.db"):
                src = local_dir / fname
                dst = exe_dir / fname
                if src.exists():
                    shutil.copy2(src, dst)
            marker.write_text("Portable mode enabled — settings and history are stored in this folder.\n", encoding="utf-8")
            return True, f"Portable Mode enabled. Settings and history copied to:\n{exe_dir}\n\nRestart the app to apply."
        except OSError as exc:
            return False, f"Failed to enable Portable Mode: {exc}"
    else:
        try:
            local_dir.mkdir(parents=True, exist_ok=True)
            for fname in ("config.json", "catalog.db"):
                src = exe_dir / fname
                dst = local_dir / fname
                if src.exists():
                    shutil.copy2(src, dst)
            marker.unlink(missing_ok=True)
            return True, f"Portable Mode disabled. Settings and history copied to:\n{local_dir}\n\nRestart the app to apply."
        except OSError as exc:
            return False, f"Failed to disable Portable Mode: {exc}"


DATA_DIR = _resolve_data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
DB_PATH = DATA_DIR / "catalog.db"
ASSETS_DIR = RESOURCE_DIR / "assets"
ICON_PATH = ASSETS_DIR / "app.ico"
THEME_DARK = "dark"
THEME_LIGHT = "light"


def _normalize_theme(value: Any) -> str:
    raw = str(value or "").strip().lower()
    return THEME_LIGHT if raw == THEME_LIGHT else THEME_DARK


def _load_theme_pixmap(theme: str) -> QPixmap:
    filename = "theme_light.jpg" if _normalize_theme(theme) == THEME_LIGHT else "theme_dark.jpg"
    path = ASSETS_DIR / filename
    if not path.exists():
        return QPixmap()
    return QPixmap(str(path))

DEFAULT_CONFIG: Dict[str, Any] = {
    "server": "irc.irchighway.net",
    "port": 6697,
    "use_tls": True,
    "verify_tls_cert": False,
    "channel": "#ebooks",
    "search_prefix": "@search",
    "download_dir": str(Path.home() / "Downloads" / "Books"),
    "network_interface": INTERFACE_AUTO_VPN,
    "verify_mullvad_exit_ip": True,
    "randomize_identity": True,
    "custom_nick": "",
    "auto_retry_search": True,
    "join_settle_seconds": 6,
    "cooldown_seconds": 10,
    "search_timeout_seconds": 90,
    "queue_wait_timeout_seconds": 180,
    "transfer_stall_timeout_seconds": 30,
    "auto_extract_book_zips": True,
    "auto_fallback_alt_bots": True,
    "track_download_history": True,
    "clean_saved_filenames": False,
    "organize_by_author": False,
    "notify_queue_complete": True,
    "deprioritized_bots": [],
    "check_for_updates": True,
    "show_topic_banner": True,
    "show_notices_badge": True,
    "honest_ctcp_version": False,
    "nickserv_enabled": False,
    "nickserv_service": "NickServ",
    "nickserv_password_dpapi": "",
    "default_format_filter": "ALL",
    "window_width": 0,
    "window_height": 0,
    "theme": THEME_DARK,
    "saved_channels": [
        {
            "name": "IRCHighWay #ebooks",
            "server": "irc.irchighway.net",
            "port": 6697,
            "use_tls": True,
            "verify_tls_cert": False,
            "channel": "#ebooks",
            "search_prefix": "@search",
        },
        {
            "name": "Undernet #bookz",
            "server": "irc.undernet.org",
            "port": 6667,
            "use_tls": False,
            "verify_tls_cert": False,
            "channel": "#bookz",
            "search_prefix": "@search",
        },
    ],
}

STAGE_LABELS = {
    "idle": "Ready — search by author, title, or series.",
    "backoff": "Waiting for polite channel/bot rate-limit cooldown…",
    "vpn_check": "Step 1/5 · Checking network interface…",
    "connecting": "Step 2/5 · Connecting to IRC & joining channel…",
    "searching": "Step 3/5 · Waiting for search bot DCC list…",
    "receiving_list": "Step 4/5 · Downloading search results archive…",
    "parsing": "Step 5/5 · Parsing & cataloging results…",
    "done": "Catalog ready.",
    "error": "Search failed.",
}

DARK_QSS = """
* {
    font-family: "Segoe UI", system-ui, sans-serif;
    font-size: 9.5pt;
    color: #f3f0f2;
}
QMainWindow, QDialog {
    background-color: #090a0c;
}
QWidget#rootCanvas {
    background-color: #090a0c;
}
QFrame#card {
    background-color: rgba(14, 14, 17, 178);
    border: 1px solid #35232b;
    border-radius: 8px;
}
QFrame#vpnBanner {
    background-color: rgba(66, 16, 28, 220);
    border: 1px solid #f43f5e;
    border-radius: 8px;
}
QFrame#alertBanner {
    background-color: rgba(54, 38, 12, 225);
    border: 1px solid rgba(251, 191, 36, 0.8);
    border-radius: 8px;
}
QFrame#alertBannerErr {
    background-color: rgba(66, 16, 28, 225);
    border: 1px solid #f43f5e;
    border-radius: 8px;
}
QFrame#topicBanner {
    background-color: rgba(20, 16, 20, 195);
    border: 1px solid #442b36;
    border-radius: 8px;
}
QPushButton#noticesPill {
    background-color: rgba(54, 38, 12, 215);
    border: 1px solid rgba(251, 191, 36, 0.78);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #fde68a;
}
QPushButton#noticesPill:hover {
    background-color: rgba(74, 52, 16, 235);
    border: 1px solid #fbbf24;
}
QLabel#statusPill {
    background-color: rgba(20, 18, 22, 195);
    border: 1px solid #3a2931;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 600;
    color: #dfd3d8;
}
QLabel#statusPillOk {
    background-color: rgba(15, 38, 30, 210);
    border: 1px solid rgba(52, 211, 153, 0.7);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #6ee7b7;
}
QLabel#statusPillErr {
    background-color: rgba(66, 16, 28, 215);
    border: 1px solid rgba(251, 113, 133, 0.75);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #fda4af;
}
QLabel#statusPillWarn {
    background-color: rgba(54, 38, 12, 215);
    border: 1px solid rgba(251, 191, 36, 0.7);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #fde68a;
}
QLabel#brandTitle {
    font-size: 12.5pt;
    font-weight: 700;
    color: #ffffff;
}
QLabel#brandBadge {
    background: rgba(190, 18, 60, 0.25);
    border: 1px solid #f43f5e;
    color: #ffe4e6;
    font-size: 12pt;
    font-weight: 800;
    border-radius: 7px;
}
QLabel#sectionLabel {
    font-size: 8pt;
    font-weight: 700;
    color: #d69fae;
    letter-spacing: 0.6px;
}
QLabel#muted {
    color: #bfaeb5;
    font-size: 9pt;
}
QLabel#countBadge {
    background-color: rgba(24, 18, 22, 200);
    color: #ffe4e6;
    border: 1px solid #3f2832;
    border-radius: 6px;
    padding: 3px 9px;
    font-size: 8.5pt;
    font-weight: 600;
}
QLabel#noticeOk {
    color: #e8dde1;
    font-size: 9pt;
    font-weight: 500;
}
QLabel#noticeErr {
    color: #fda4af;
    font-size: 9pt;
    font-weight: 600;
}
QLabel#triggerBar {
    color: #ccb0ba;
    font-family: "Consolas", monospace;
    font-size: 8.5pt;
    padding: 3px 2px 0 2px;
}
QLabel#versionLabel {
    color: #967c86;
    font-size: 8pt;
    padding: 0 2px;
}
QLineEdit, QSpinBox {
    background-color: rgba(10, 10, 13, 210);
    border: 1px solid #3d2831;
    border-radius: 7px;
    padding: 6px 10px;
    color: #ffffff;
    selection-background-color: #e11d48;
}
QLineEdit:focus, QSpinBox:focus {
    border: 1px solid #f43f5e;
    background-color: rgba(15, 13, 17, 230);
}
QLineEdit#heroSearch {
    font-size: 10.5pt;
    padding: 8px 12px;
    border-radius: 7px;
    background-color: rgba(10, 10, 13, 205);
    border: 1px solid #4a2c38;
}
QLineEdit#heroSearch:focus {
    border: 1px solid #f43f5e;
}
QComboBox {
    background-color: rgba(24, 18, 22, 195);
    border: 1px solid #3d2831;
    border-radius: 7px;
    padding: 5px 26px 5px 10px;
    color: #f3f0f2;
    min-width: 115px;
}
QComboBox:hover {
    background-color: rgba(48, 22, 33, 220);
    border-color: #e11d48;
}
QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: center right;
    border: none;
    width: 24px;
}
QComboBox::down-arrow {
    image: url("__CHEVRON__");
    width: 12px;
    height: 8px;
}
QComboBox QAbstractItemView {
    background-color: #161215;
    border: 1px solid #4f2b38;
    border-radius: 6px;
    selection-background-color: rgba(225, 29, 72, 0.35);
    selection-color: #ffffff;
    outline: none;
}
QPushButton {
    background-color: rgba(24, 18, 22, 195);
    border: 1px solid #3d2831;
    border-radius: 7px;
    padding: 5px 12px;
    color: #f3f0f2;
    font-weight: 600;
}
QPushButton:hover {
    background-color: rgba(48, 22, 33, 220);
    border-color: #e11d48;
}
QPushButton:pressed {
    background-color: rgba(32, 15, 22, 230);
}
QPushButton:disabled {
    background-color: rgba(18, 15, 18, 150);
    border-color: #291f24;
    color: #7c6770;
}
QPushButton#primaryBtn {
    background-color: #e11d48;
    border: 1px solid #f43f5e;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#primaryBtn:hover {
    background-color: #f43f5e;
    border-color: #fb7185;
}
QPushButton#primaryBtn:pressed {
    background-color: #be123c;
}
QPushButton#primaryBtn:disabled {
    background-color: rgba(52, 24, 34, 180);
    border-color: #3f222d;
    color: #9e7e8a;
}
QPushButton#heroSearchBtn {
    background-color: #e11d48;
    border: 1px solid #f43f5e;
    border-radius: 7px;
    color: #ffffff;
    font-size: 10pt;
    font-weight: 700;
    padding: 8px 20px;
}
QPushButton#heroSearchBtn:hover {
    background-color: #f43f5e;
    border-color: #fb7185;
}
QPushButton#heroSearchBtn:disabled {
    background-color: rgba(52, 24, 34, 180);
    border-color: #3f222d;
    color: #9e7e8a;
}
QPushButton#dangerBtn {
    background-color: rgba(66, 16, 28, 200);
    border: 1px solid #f43f5e;
    color: #fda4af;
    font-weight: 600;
}
QPushButton#dangerBtn:hover {
    background-color: rgba(96, 22, 40, 225);
}
QPushButton#updatePill {
    background-color: rgba(15, 38, 30, 215);
    border: 1px solid rgba(52, 211, 153, 0.75);
    border-radius: 11px;
    padding: 3px 12px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #6ee7b7;
}
QPushButton#updatePill:hover {
    background-color: rgba(22, 60, 46, 235);
    border-color: #6ee7b7;
    color: #a7f3d0;
}
QPushButton#highlightPromptBtn {
    background-color: rgba(225, 29, 72, 0.24);
    border: 1px solid #f43f5e;
    border-radius: 11px;
    padding: 3px 12px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #ffe4e6;
}
QPushButton#highlightPromptBtn:hover {
    background-color: #e11d48;
    border-color: #fb7185;
    color: #ffffff;
}
QListWidget {
    background-color: rgba(12, 12, 15, 195);
    border: 1px solid #35232b;
    border-radius: 7px;
    outline: none;
}
QListWidget::item {
    padding: 6px 10px;
    border-radius: 5px;
    color: #e6d8dd;
}
QListWidget::item:hover {
    background-color: rgba(225, 29, 72, 0.16);
    color: #ffffff;
}
QListWidget::item:selected {
    background-color: rgba(225, 29, 72, 0.30);
    color: #ffffff;
    font-weight: 600;
}
QTableWidget {
    background-color: rgba(12, 12, 15, 168);
    alternate-background-color: rgba(22, 18, 21, 172);
    border: 1px solid #35232b;
    border-radius: 8px;
    gridline-color: transparent;
    selection-background-color: rgba(225, 29, 72, 0.28);
    selection-color: #ffffff;
    outline: none;
}
QTableWidget::item {
    padding: 0 8px;
    border: none;
    color: #f3f0f2;
}
QTableWidget::item:hover {
    background-color: rgba(225, 29, 72, 0.18);
}
QHeaderView::section {
    background-color: rgba(22, 16, 20, 215);
    color: #e8cdd5;
    font-size: 8.5pt;
    font-weight: 700;
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid #3f2832;
}
QHeaderView::section:hover {
    color: #ffffff;
    background-color: rgba(54, 24, 34, 225);
}
QTabWidget::pane {
    border: 1px solid #35232b;
    border-radius: 8px;
    background-color: rgba(14, 14, 17, 178);
    top: -1px;
}
QTabBar::tab {
    background-color: transparent;
    color: #bfa6af;
    font-weight: 600;
    padding: 6px 14px;
    margin-right: 4px;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:selected {
    color: #ffffff;
    border-bottom: 2px solid #f43f5e;
}
QTabBar::tab:hover:!selected {
    color: #fecdd3;
}
QProgressBar {
    background-color: rgba(34, 20, 26, 200);
    border: 1px solid #3f2832;
    border-radius: 4px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #f43f5e;
    border-radius: 3px;
}
QPlainTextEdit#logView {
    background-color: rgba(10, 10, 13, 195);
    border: 1px solid #35232b;
    border-radius: 7px;
    font-family: "Consolas", monospace;
    font-size: 8.5pt;
    color: #e6d8dd;
    padding: 6px;
}
QSplitter::handle {
    background-color: transparent;
    height: 7px;
}
QSplitter::handle:hover {
    background-color: rgba(244, 63, 94, 0.35);
}
QCheckBox {
    spacing: 7px;
    color: #f3f0f2;
    font-weight: 500;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #6b3b4b;
    background-color: rgba(14, 12, 15, 210);
}
QCheckBox::indicator:checked {
    background-color: #f43f5e;
    border: 1px solid #fb7185;
    image: url("__CHECK__");
}
QMenu {
    background-color: #161215;
    border: 1px solid #4f2b38;
    border-radius: 7px;
    padding: 5px;
}
QMenu::item {
    padding: 6px 20px 6px 12px;
    border-radius: 5px;
    color: #f3f0f2;
}
QMenu::item:selected {
    background-color: rgba(225, 29, 72, 0.35);
    color: #ffffff;
}
QScrollBar:vertical {
    background: rgba(12, 10, 13, 160);
    width: 10px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #593240;
    border-radius: 4px;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #e11d48;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
    height: 0;
}
QScrollBar:horizontal {
    background: rgba(12, 10, 13, 160);
    height: 10px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #593240;
    border-radius: 4px;
    min-width: 28px;
}
QScrollBar::handle:horizontal:hover {
    background: #e11d48;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: none;
    width: 0;
}
QToolTip {
    background-color: #161215;
    color: #f3f0f2;
    border: 1px solid #4f2b38;
    border-radius: 5px;
    padding: 4px 8px;
}
"""

LIGHT_QSS = """
* {
    font-family: "Segoe UI", system-ui, sans-serif;
    font-size: 9.5pt;
    color: #0f2429;
}
QMainWindow, QDialog {
    background-color: #edf4f6;
}
QWidget#rootCanvas {
    background-color: #edf4f6;
}
QFrame#card {
    background-color: rgba(255, 255, 255, 186);
    border: 1px solid #b8d8da;
    border-radius: 8px;
}
QFrame#vpnBanner {
    background-color: rgba(254, 226, 226, 230);
    border: 1px solid #dc2626;
    border-radius: 8px;
}
QFrame#alertBanner {
    background-color: rgba(254, 243, 199, 232);
    border: 1px solid #d97706;
    border-radius: 8px;
}
QFrame#alertBannerErr {
    background-color: rgba(254, 226, 226, 232);
    border: 1px solid #dc2626;
    border-radius: 8px;
}
QFrame#topicBanner {
    background-color: rgba(235, 248, 248, 218);
    border: 1px solid #9fd0ce;
    border-radius: 8px;
}
QPushButton#noticesPill {
    background-color: rgba(254, 243, 199, 225);
    border: 1px solid #d97706;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #92400e;
}
QPushButton#noticesPill:hover {
    background-color: rgba(253, 230, 138, 240);
    border: 1px solid #b45309;
}
QLabel#statusPill {
    background-color: rgba(255, 255, 255, 200);
    border: 1px solid #a9ced1;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 600;
    color: #1c3d45;
}
QLabel#statusPillOk {
    background-color: rgba(220, 252, 231, 225);
    border: 1px solid #16a34a;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #166534;
}
QLabel#statusPillErr {
    background-color: rgba(254, 226, 226, 225);
    border: 1px solid #dc2626;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #991b1b;
}
QLabel#statusPillWarn {
    background-color: rgba(254, 243, 199, 225);
    border: 1px solid #d97706;
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #92400e;
}
QLabel#brandTitle {
    font-size: 12.5pt;
    font-weight: 700;
    color: #0b2429;
}
QLabel#brandBadge {
    background: #0d9488;
    border: 1px solid #0f766e;
    color: #ffffff;
    font-size: 12pt;
    font-weight: 800;
    border-radius: 7px;
}
QLabel#sectionLabel {
    font-size: 8pt;
    font-weight: 700;
    color: #0f766e;
    letter-spacing: 0.6px;
}
QLabel#muted {
    color: #365c63;
    font-size: 9pt;
}
QLabel#countBadge {
    background-color: rgba(224, 244, 244, 210);
    color: #0f5f59;
    border: 1px solid #9fd0ce;
    border-radius: 6px;
    padding: 3px 9px;
    font-size: 8.5pt;
    font-weight: 600;
}
QLabel#noticeOk {
    color: #163b42;
    font-size: 9pt;
    font-weight: 500;
}
QLabel#noticeErr {
    color: #b91c1c;
    font-size: 9pt;
    font-weight: 600;
}
QLabel#triggerBar {
    color: #245259;
    font-family: "Consolas", monospace;
    font-size: 8.5pt;
    padding: 3px 2px 0 2px;
}
QLabel#versionLabel {
    color: #4d787e;
    font-size: 8pt;
    padding: 0 2px;
}
QLineEdit, QSpinBox {
    background-color: rgba(255, 255, 255, 212);
    border: 1px solid #a3cbcd;
    border-radius: 7px;
    padding: 6px 10px;
    color: #0f2429;
    selection-background-color: #2dd4bf;
    selection-color: #042f2e;
}
QLineEdit:focus, QSpinBox:focus {
    border: 1px solid #0d9488;
    background-color: rgba(255, 255, 255, 242);
}
QLineEdit#heroSearch {
    font-size: 10.5pt;
    padding: 8px 12px;
    border-radius: 7px;
    background-color: rgba(255, 255, 255, 216);
    border: 1px solid #93c4c7;
}
QLineEdit#heroSearch:focus {
    border: 1px solid #0d9488;
}
QComboBox {
    background-color: rgba(255, 255, 255, 200);
    border: 1px solid #a3cbcd;
    border-radius: 7px;
    padding: 5px 26px 5px 10px;
    color: #0f2429;
    min-width: 115px;
}
QComboBox:hover {
    background-color: rgba(230, 248, 247, 230);
    border-color: #0d9488;
}
QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: center right;
    border: none;
    width: 24px;
}
QComboBox::down-arrow {
    image: url("__CHEVRON__");
    width: 12px;
    height: 8px;
}
QComboBox QAbstractItemView {
    background-color: #f6fbfb;
    border: 1px solid #8ec2c4;
    border-radius: 6px;
    selection-background-color: rgba(20, 184, 166, 0.25);
    selection-color: #042f2e;
    outline: none;
}
QPushButton {
    background-color: rgba(255, 255, 255, 200);
    border: 1px solid #a3cbcd;
    border-radius: 7px;
    padding: 5px 12px;
    color: #0f2429;
    font-weight: 600;
}
QPushButton:hover {
    background-color: rgba(230, 248, 247, 230);
    border-color: #0d9488;
}
QPushButton:pressed {
    background-color: rgba(204, 240, 238, 235);
}
QPushButton:disabled {
    background-color: rgba(230, 241, 242, 165);
    border-color: #c2dad9;
    color: #77989b;
}
QPushButton#primaryBtn {
    background-color: #0d9488;
    border: 1px solid #0f766e;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#primaryBtn:hover {
    background-color: #14b8a6;
    border-color: #0d9488;
}
QPushButton#primaryBtn:pressed {
    background-color: #0f766e;
}
QPushButton#primaryBtn:disabled {
    background-color: rgba(196, 224, 224, 190);
    border-color: #aecfcc;
    color: #5f8688;
}
QPushButton#heroSearchBtn {
    background-color: #0d9488;
    border: 1px solid #0f766e;
    border-radius: 7px;
    color: #ffffff;
    font-size: 10pt;
    font-weight: 700;
    padding: 8px 20px;
}
QPushButton#heroSearchBtn:hover {
    background-color: #14b8a6;
    border-color: #0d9488;
}
QPushButton#heroSearchBtn:disabled {
    background-color: rgba(196, 224, 224, 190);
    border-color: #aecfcc;
    color: #5f8688;
}
QPushButton#dangerBtn {
    background-color: rgba(254, 226, 226, 220);
    border: 1px solid #dc2626;
    color: #991b1b;
    font-weight: 600;
}
QPushButton#dangerBtn:hover {
    background-color: #fecaca;
}
QPushButton#updatePill {
    background-color: rgba(220, 252, 231, 230);
    border: 1px solid #16a34a;
    border-radius: 11px;
    padding: 3px 12px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #166534;
}
QPushButton#updatePill:hover {
    background-color: rgba(187, 247, 208, 245);
    border-color: #15803d;
    color: #14532d;
}
QPushButton#highlightPromptBtn {
    background-color: rgba(13, 148, 136, 0.16);
    border: 1px solid #0d9488;
    border-radius: 11px;
    padding: 3px 12px;
    font-size: 8.5pt;
    font-weight: 700;
    color: #0f5f59;
}
QPushButton#highlightPromptBtn:hover {
    background-color: #0d9488;
    border-color: #0f766e;
    color: #ffffff;
}
QListWidget {
    background-color: rgba(255, 255, 255, 195);
    border: 1px solid #b8d8da;
    border-radius: 7px;
    outline: none;
}
QListWidget::item {
    padding: 6px 10px;
    border-radius: 5px;
    color: #15393f;
}
QListWidget::item:hover {
    background-color: rgba(20, 184, 166, 0.14);
    color: #042f2e;
}
QListWidget::item:selected {
    background-color: rgba(20, 184, 166, 0.24);
    color: #042f2e;
    font-weight: 600;
}
QTableWidget {
    background-color: rgba(255, 255, 255, 174);
    alternate-background-color: rgba(232, 245, 246, 178);
    border: 1px solid #b8d8da;
    border-radius: 8px;
    gridline-color: transparent;
    selection-background-color: rgba(20, 184, 166, 0.22);
    selection-color: #042f2e;
    outline: none;
}
QTableWidget::item {
    padding: 0 8px;
    border: none;
    color: #0f2429;
}
QTableWidget::item:hover {
    background-color: rgba(20, 184, 166, 0.15);
}
QHeaderView::section {
    background-color: rgba(226, 242, 243, 215);
    color: #0e3d42;
    font-size: 8.5pt;
    font-weight: 700;
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid #a9ced1;
}
QHeaderView::section:hover {
    color: #042f2e;
    background-color: rgba(204, 236, 235, 225);
}
QTabWidget::pane {
    border: 1px solid #b8d8da;
    border-radius: 8px;
    background-color: rgba(255, 255, 255, 186);
    top: -1px;
}
QTabBar::tab {
    background-color: transparent;
    color: #365c63;
    font-weight: 600;
    padding: 6px 14px;
    margin-right: 4px;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:selected {
    color: #042f2e;
    border-bottom: 2px solid #14b8a6;
}
QTabBar::tab:hover:!selected {
    color: #0d9488;
}
QProgressBar {
    background-color: rgba(212, 234, 235, 200);
    border: 1px solid #a9ced1;
    border-radius: 4px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #14b8a6;
    border-radius: 3px;
}
QPlainTextEdit#logView {
    background-color: rgba(248, 252, 252, 210);
    border: 1px solid #b8d8da;
    border-radius: 7px;
    font-family: "Consolas", monospace;
    font-size: 8.5pt;
    color: #15393f;
    padding: 6px;
}
QSplitter::handle {
    background-color: transparent;
    height: 7px;
}
QSplitter::handle:hover {
    background-color: rgba(13, 148, 136, 0.3);
}
QCheckBox {
    spacing: 7px;
    color: #0f2429;
    font-weight: 500;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #6ba5a8;
    background-color: rgba(255, 255, 255, 220);
}
QCheckBox::indicator:checked {
    background-color: #0d9488;
    border: 1px solid #0f766e;
    image: url("__CHECK__");
}
QMenu {
    background-color: #f6fbfb;
    border: 1px solid #8ec2c4;
    border-radius: 7px;
    padding: 5px;
}
QMenu::item {
    padding: 6px 20px 6px 12px;
    border-radius: 5px;
    color: #0f2429;
}
QMenu::item:selected {
    background-color: rgba(20, 184, 166, 0.25);
    color: #042f2e;
}
QScrollBar:vertical {
    background: rgba(232, 243, 244, 165);
    width: 10px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #8ec2c4;
    border-radius: 4px;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #0d9488;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
    height: 0;
}
QScrollBar:horizontal {
    background: rgba(232, 243, 244, 165);
    height: 10px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #8ec2c4;
    border-radius: 4px;
    min-width: 28px;
}
QScrollBar::handle:horizontal:hover {
    background: #0d9488;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: none;
    width: 0;
}
QToolTip {
    background-color: #f6fbfb;
    color: #0f2429;
    border: 1px solid #8ec2c4;
    border-radius: 5px;
    padding: 4px 8px;
}
"""


def _theme_stylesheet(theme: str) -> str:
    is_light = _normalize_theme(theme) == THEME_LIGHT
    qss = LIGHT_QSS if is_light else DARK_QSS
    chevron = (ASSETS_DIR / ("chevron_light.png" if is_light else "chevron_dark.png")).as_posix()
    check = (ASSETS_DIR / "check_white.png").as_posix()
    return qss.replace("__CHEVRON__", chevron).replace("__CHECK__", check)


def _safe_open_path(parent: QWidget, target: Path, *, ensure_dir: bool = False) -> None:
    try:
        if ensure_dir and not target.exists():
            target.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(target))  # type: ignore[attr-defined]
    except OSError as exc:
        QMessageBox.warning(parent, "Could Not Open Path", f"Failed to open:\n{target}\n\n{exc}")


class ThemedCanvas(QWidget):
    """Root window canvas painting background art on the right edge (cached per size)."""

    def __init__(self, theme: str = THEME_DARK) -> None:
        super().__init__()
        self.setObjectName("rootCanvas")
        self._theme = _normalize_theme(theme)
        self._pixmap = QPixmap()
        self._scaled_pixmap = QPixmap()
        self._scaled_size = QSize()
        self._scaled_dpr = 1.0
        self.set_theme(self._theme)

    def set_theme(self, theme: str) -> None:
        self._theme = _normalize_theme(theme)
        self._pixmap = _load_theme_pixmap(self._theme)
        self._scaled_pixmap = QPixmap()
        self._scaled_size = QSize()
        self._scaled_dpr = 1.0
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        is_light = self._theme == THEME_LIGHT
        bg = QColor("#edf4f6") if is_light else QColor("#090a0c")
        painter.fillRect(self.rect(), bg)
        if not self._pixmap.isNull():
            dpr = max(1.0, float(self.devicePixelRatioF()))
            if (
                self._scaled_pixmap.isNull()
                or self._scaled_size != self.size()
                or abs(self._scaled_dpr - dpr) > 0.01
            ):
                target_px = QSize(max(1, int(round(self.width() * dpr))), max(1, int(round(self.height() * dpr))))
                scaled_px = self._pixmap.scaled(
                    target_px,
                    Qt.KeepAspectRatioByExpanding,
                    Qt.SmoothTransformation,
                )
                scaled_px.setDevicePixelRatio(dpr)
                self._scaled_pixmap = scaled_px
                self._scaled_size = self.size()
                self._scaled_dpr = dpr
            scaled = self._scaled_pixmap
            logical_w = scaled.width() / dpr
            logical_h = scaled.height() / dpr
            painter.setOpacity(0.56 if is_light else 0.62)
            x = int(round(self.width() - logical_w))
            y = int(round((self.height() - logical_h) / 2))
            painter.drawPixmap(QRect(x, y, int(round(logical_w)), int(round(logical_h))), scaled)
            painter.setOpacity(1.0)
            # Subtle left-side scrim so titles stay crisp while background art pops on the right
            scrim = QLinearGradient(0, 0, self.width() * 0.62, 0)
            if is_light:
                scrim.setColorAt(0.0, QColor(237, 244, 246, 200))
                scrim.setColorAt(0.65, QColor(237, 244, 246, 90))
                scrim.setColorAt(1.0, QColor(237, 244, 246, 0))
            else:
                scrim.setColorAt(0.0, QColor(9, 10, 12, 200))
                scrim.setColorAt(0.65, QColor(9, 10, 12, 95))
                scrim.setColorAt(1.0, QColor(9, 10, 12, 0))
            painter.fillRect(self.rect(), scrim)
        super().paintEvent(event)


def _natural_key(value: str) -> list:
    parts = re.split(r"(\d+)", str(value or "").lower())
    return [int(p) if p.isdigit() else p for p in parts]


def apply_stacked_sort(entries: List[dict], sort_stack: List[Tuple[str, str]]) -> List[dict]:
    """Apply stable multi-column sorting in priority order (first item is primary)."""
    key_map = {
        "title": lambda x: _natural_key(x.get("title", "")),
        "author": lambda x: _natural_key(x.get("author", "")),
        "format": lambda x: str(x.get("format", "")).lower(),
        "size": lambda x: int(x.get("size_bytes", 0) or 0),
        "bot": lambda x: _natural_key(x.get("bot", "")),
    }
    rows = list(entries)
    for col, direction in reversed(sort_stack):
        key_fn = key_map.get(col)
        if key_fn is not None:
            rows.sort(key=key_fn, reverse=(direction == "desc"))
    return rows


def _apply_dark_titlebar(window: QWidget, dark: bool = True) -> None:
    if sys.platform != "win32":
        return
    try:
        hwnd = int(window.winId())
        val = ctypes.c_int(1 if dark else 0)
        res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(val), ctypes.sizeof(val)
        )
        if res != 0:
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 19, ctypes.byref(val), ctypes.sizeof(val)
            )
    except Exception:
        pass


def _fmt_bytes(n: int | float) -> str:
    val = float(n or 0)
    if val <= 0:
        return "—"
    if val < 1024:
        return f"{int(val)} B"
    if val < 1024 * 1024:
        return f"{val / 1024:.1f} KB"
    return f"{val / (1024 * 1024):.2f} MB"


class EventBridge(QObject):
    """Thread-safe signal bridge from background asyncio/VPN threads to Qt UI."""

    event_received = Signal(str, dict)


class AppBackend:
    """In-process backend managing config, SQLite, Mullvad watcher, and asyncio IRC loop."""

    def __init__(self, emit_cb, *, allow_update_check: bool = True, smoke_test: bool = False) -> None:
        self._emit_cb = emit_cb
        self._smoke_test = smoke_test
        self._config_lock = threading.Lock()
        self._vpn_state_lock = threading.Lock()
        self._pending_portable_sync: Optional[Tuple[bool, Path, Path]] = None
        self.config = self._load_config()
        self.store = CatalogStore(":memory:" if smoke_test else DB_PATH)
        if not smoke_test:
            self.store.mark_interrupted_downloads()
            self.store.mark_interrupted_searches()
        self.vpn_status = resolve_network_interface(str(self.config.get("network_interface") or INTERFACE_AUTO_VPN))
        self._last_vpn_connected = self.vpn_status.connected
        self._last_vpn_ip = self.vpn_status.ipv4
        self.engine = BookFetcherEngine(
            store=self.store,
            config_getter=self.get_config,
            emit=self._emit,
        )

        self.loop = asyncio.new_event_loop()
        self._loop_thread = threading.Thread(target=self._run_loop, daemon=True)
        self._loop_thread.start()

        self._stop_event = threading.Event()
        self._vpn_thread = threading.Thread(target=self._watch_vpn, daemon=True)
        self._vpn_thread.start()

        if allow_update_check and bool(self.config.get("check_for_updates", True)) and self.vpn_status.connected:
            bind_ip = self.vpn_status.ipv4

            def _check() -> None:
                info = check_latest_release(bind_ip)
                if info:
                    self._emit("update_available", info)

            threading.Thread(target=_check, daemon=True).start()

    def _emit(self, event: str, data: dict) -> None:
        try:
            self._emit_cb(event, data)
        except Exception:
            pass

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def _watch_vpn(self) -> None:
        while not self._stop_event.wait(3.0):
            iface_setting = str(self.get_config().get("network_interface") or INTERFACE_AUTO_VPN)
            status = resolve_network_interface(interface_setting=iface_setting)
            self.vpn_status = status
            with self._vpn_state_lock:
                changed = (status.connected != self._last_vpn_connected) or (status.ipv4 != self._last_vpn_ip)
                if changed:
                    self._last_vpn_connected = status.connected
                    self._last_vpn_ip = status.ipv4
            if changed:
                clear_exit_ip_cache()
                self._emit("vpn_status", status.to_dict())
                if not status.connected:
                    self._emit(
                        "log",
                        {
                            "level": "error",
                            "message": "Bound network interface disconnected — cancelling active transfers and dropping IRC session immediately.",
                            "ts": time.time(),
                        },
                    )
                    self.loop.call_soon_threadsafe(self.engine.cancel_active_transfer)
                    if self.engine.irc.state in ("connecting", "connected"):
                        asyncio.run_coroutine_threadsafe(self.engine.irc.disconnect(), self.loop)
                elif self.engine.irc.state in ("connecting", "connected"):
                    self._emit(
                        "log",
                        {
                            "level": "warn",
                            "message": "VPN IP changed — resetting IRC connection to bind the new address.",
                            "ts": time.time(),
                        },
                    )
                    asyncio.run_coroutine_threadsafe(self.engine.irc.disconnect(), self.loop)

    def _load_config(self) -> Dict[str, Any]:
        cfg = dict(DEFAULT_CONFIG)
        cfg["saved_channels"] = [dict(c) for c in DEFAULT_CONFIG["saved_channels"]]
        existed = CONFIG_PATH.exists()
        changed = not existed
        if existed:
            try:
                raw_loaded = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                if isinstance(raw_loaded, dict):
                    for k, v in raw_loaded.items():
                        if k in DEFAULT_CONFIG:
                            cfg[k] = v
                        else:
                            changed = True
                    if "network_interface" not in raw_loaded and raw_loaded.get("vpn_adapter_match"):
                        cfg["network_interface"] = str(raw_loaded["vpn_adapter_match"])
                        changed = True
                else:
                    raise ValueError("config root is not an object")
            except Exception:
                try:
                    shutil.copy2(CONFIG_PATH, CONFIG_PATH.with_name(CONFIG_PATH.name + ".corrupt"))
                except OSError:
                    pass
                changed = True

        try:
            cfg["port"] = max(1, min(65535, int(cfg.get("port", 6697))))
        except (TypeError, ValueError):
            cfg["port"] = 6697
            changed = True
        for int_key, lo, hi, default_val in (
            ("join_settle_seconds", 0, 30, 6),
            ("cooldown_seconds", 0, 120, 10),
            ("search_timeout_seconds", 10, 300, 90),
            ("queue_wait_timeout_seconds", 15, 600, 180),
            ("transfer_stall_timeout_seconds", 10, 180, 30),
            ("window_width", 0, 10000, 0),
            ("window_height", 0, 10000, 0),
        ):
            try:
                cfg[int_key] = max(lo, min(hi, int(cfg.get(int_key, default_val))))
            except (TypeError, ValueError):
                cfg[int_key] = default_val
                changed = True
        raw_iface = cfg.get("network_interface")
        if not isinstance(raw_iface, str) or not raw_iface.strip():
            cfg["network_interface"] = INTERFACE_AUTO_VPN
            changed = True
        if not str(cfg.get("download_dir") or "").strip():
            cfg["download_dir"] = str(Path.home() / "Downloads" / "Books")
            changed = True
        if not isinstance(cfg.get("deprioritized_bots"), list):
            cfg["deprioritized_bots"] = []
            changed = True
        if not isinstance(cfg.get("saved_channels"), list) or not cfg["saved_channels"]:
            cfg["saved_channels"] = [dict(c) for c in DEFAULT_CONFIG["saved_channels"]]
            changed = True
        if changed and not self._smoke_test:
            _atomic_write_json(CONFIG_PATH, cfg)
        return cfg

    def get_config(self) -> Dict[str, Any]:
        with self._config_lock:
            return dict(self.config)

    def update_config(self, updates: Dict[str, Any], *, recheck_vpn: bool = True) -> Dict[str, Any]:
        with self._config_lock:
            for k, v in updates.items():
                if k in DEFAULT_CONFIG:
                    self.config[k] = v
            self.config["channel"] = _sanitize_channel(str(self.config.get("channel") or "#ebooks"))
            if not isinstance(self.config.get("network_interface"), str) or not str(self.config.get("network_interface")).strip():
                self.config["network_interface"] = INTERFACE_AUTO_VPN
            if not str(self.config.get("download_dir") or "").strip():
                self.config["download_dir"] = str(Path.home() / "Downloads" / "Books")
            if not self._smoke_test:
                _atomic_write_json(CONFIG_PATH, self.config)
            copy = dict(self.config)
        if recheck_vpn:
            self.recheck_vpn()
        return copy

    def recheck_vpn(self) -> dict:
        status = resolve_network_interface(str(self.get_config().get("network_interface") or INTERFACE_AUTO_VPN))
        self.vpn_status = status
        with self._vpn_state_lock:
            self._last_vpn_connected = status.connected
            self._last_vpn_ip = status.ipv4
        d = status.to_dict()
        self._emit("vpn_status", d)
        return d

    def start_search(self, query: str) -> None:
        async def _runner() -> None:
            try:
                await self.engine.run_search(query)
            except Exception as exc:
                self._emit(
                    "log",
                    {"level": "error", "message": f"Search failed: {exc}", "ts": time.time()},
                )

        asyncio.run_coroutine_threadsafe(_runner(), self.loop)

    def cancel_search(self) -> None:
        self.loop.call_soon_threadsafe(self.engine.cancel_search)

    def enqueue_downloads(self, items: List[dict]) -> None:
        self.loop.call_soon_threadsafe(self.engine.enqueue_downloads, list(items))

    def cancel_download(self, download_id: int) -> None:
        self.loop.call_soon_threadsafe(self.engine.cancel_download, int(download_id))

    def clear_finished_downloads(self) -> None:
        self.loop.call_soon_threadsafe(self.engine.clear_finished)

    def disconnect_irc(self) -> None:
        asyncio.run_coroutine_threadsafe(self.engine.irc.disconnect(), self.loop)

    def clear_channel_block(self, channel: Optional[str] = None) -> None:
        self.loop.call_soon_threadsafe(self.engine.clear_channel_block, channel)

    def shutdown(self) -> None:
        self._stop_event.set()
        try:
            fut = asyncio.run_coroutine_threadsafe(self.engine.shutdown(), self.loop)
            fut.result(timeout=4)
        except Exception:
            pass
        try:
            self.loop.call_soon_threadsafe(self.loop.stop)
        except Exception:
            pass
        self._loop_thread.join(timeout=2.0)
        self._vpn_thread.join(timeout=2.0)
        self.store.close()
        if self._pending_portable_sync is not None:
            enable, exe_dir, local_root = self._pending_portable_sync
            _set_portable_mode(enable, exe_dir=exe_dir, local_app_data=local_root)
            self._pending_portable_sync = None


class _NoWheelSpinBox(QSpinBox):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.setFocusPolicy(Qt.StrongFocus)

    def wheelEvent(self, event) -> None:  # noqa: N802
        event.ignore()


class _NoWheelComboBox(QComboBox):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.setFocusPolicy(Qt.StrongFocus)

    def wheelEvent(self, event) -> None:  # noqa: N802
        event.ignore()


class SettingsDialog(QDialog):
    update_check_done = Signal(dict)

    def __init__(self, parent: QWidget, backend: AppBackend) -> None:
        super().__init__(parent)
        self.backend = backend
        self.setWindowTitle("Settings")
        scr = QApplication.primaryScreen()
        screen_h = scr.availableGeometry().height() if scr is not None else 900
        self.setMinimumWidth(680)
        self.resize(700, min(720, max(500, screen_h - 60)))
        self.setMaximumHeight(min(740, max(480, screen_h - 60)))
        _apply_dark_titlebar(self, dark=(getattr(parent, "theme", THEME_DARK) == THEME_DARK))
        self.update_check_done.connect(self._on_update_check_done)

        cfg = backend.get_config()
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea, QWidget#settingsBody { background: transparent; }")
        body_widget = QWidget()
        body_widget.setObjectName("settingsBody")
        body_lay = QVBoxLayout(body_widget)
        body_lay.setContentsMargins(0, 0, 12, 0)
        body_lay.setSpacing(10)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        form.setSpacing(10)

        self.server = QLineEdit(str(cfg.get("server", "")))
        self.port = _NoWheelSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(int(cfg.get("port", 6697)))
        self.channel = QLineEdit(str(cfg.get("channel", "#ebooks")))
        self.search_prefix = QLineEdit(str(cfg.get("search_prefix", "@search")))

        iface_row = QHBoxLayout()
        self.iface_combo = _NoWheelComboBox()
        self.iface_combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.iface_combo.setMinimumContentsLength(18)
        self._saved_iface = str(cfg.get("network_interface", INTERFACE_AUTO_VPN))
        self._populate_interfaces()
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._populate_interfaces)
        iface_row.addWidget(self.iface_combo, 1)
        iface_row.addWidget(refresh_btn)

        self.custom_nick = QLineEdit(str(cfg.get("custom_nick", "")))
        self.custom_nick.setPlaceholderText("Used only when Randomize Identity is off")

        self.cooldown = _NoWheelSpinBox()
        self.cooldown.setRange(0, 120)
        self.cooldown.setSuffix(" s")
        self.cooldown.setValue(int(cfg.get("cooldown_seconds", 10)))
        self.join_settle = _NoWheelSpinBox()
        self.join_settle.setRange(0, 30)
        self.join_settle.setSuffix(" s")
        self.join_settle.setToolTip("Polite pause after JOIN so channel topics and rules arrive before @search (recommended: 3–6s; 0 disables).")
        self.join_settle.setValue(int(cfg.get("join_settle_seconds", 6)))
        self.search_timeout = _NoWheelSpinBox()
        self.search_timeout.setRange(10, 300)
        self.search_timeout.setSuffix(" s")
        self.search_timeout.setValue(int(cfg.get("search_timeout_seconds", 90)))
        self.queue_timeout = _NoWheelSpinBox()
        self.queue_timeout.setRange(15, 600)
        self.queue_timeout.setSuffix(" s")
        self.queue_timeout.setValue(int(cfg.get("queue_wait_timeout_seconds", 180)))
        self.stall_timeout = _NoWheelSpinBox()
        self.stall_timeout.setRange(10, 180)
        self.stall_timeout.setSuffix(" s")
        self.stall_timeout.setValue(int(cfg.get("transfer_stall_timeout_seconds", 30)))

        dir_row = QHBoxLayout()
        self.download_dir = QLineEdit(str(cfg.get("download_dir", "")))
        browse_btn = QPushButton("Browse…")
        browse_btn.clicked.connect(self._browse)
        dir_row.addWidget(self.download_dir, 1)
        dir_row.addWidget(browse_btn)

        form.addRow("IRC Server", self.server)
        form.addRow("Port", self.port)
        form.addRow("Channel", self.channel)
        form.addRow("Search Command", self.search_prefix)
        form.addRow("Library Folder", dir_row)
        form.addRow("Network Interface", iface_row)
        iface_hint = QLabel("Auto detects common VPN adapters. If yours isn't listed as active, pick it manually above.")
        iface_hint.setObjectName("muted")
        iface_hint.setWordWrap(True)
        form.addRow("", iface_hint)
        form.addRow("Custom Nick (optional)", self.custom_nick)
        form.addRow("Join Settle Delay", self.join_settle)
        form.addRow("Cooldown", self.cooldown)
        form.addRow("Search Timeout", self.search_timeout)
        form.addRow("Bot Queue Timeout", self.queue_timeout)
        form.addRow("Transfer Stall Timeout", self.stall_timeout)
        body_lay.addLayout(form)

        self.use_tls = QCheckBox("Use TLS (recommended for IRCHighWay)")
        self.use_tls.setChecked(bool(cfg.get("use_tls", True)))
        self.verify_tls = QCheckBox("Verify TLS certificate (recommended; turn off for self-signed IRC)")
        self.verify_tls.setChecked(bool(cfg.get("verify_tls_cert", False)))
        self.verify_mullvad_exit = QCheckBox("Verify Mullvad exit IP (catches Split Tunneling leaks)")
        self.verify_mullvad_exit.setChecked(bool(cfg.get("verify_mullvad_exit_ip", True)))
        self.randomize_id = QCheckBox("Randomize IRC identity on every launch")
        self.randomize_id.setChecked(bool(cfg.get("randomize_identity", True)))
        self.auto_retry = QCheckBox("Auto-retry search once if no bot responds after 25s")
        self.auto_retry.setChecked(bool(cfg.get("auto_retry_search", True)))
        self.auto_fallback = QCheckBox("Auto-fallback to alternate bots if primary bot fails")
        self.auto_fallback.setChecked(bool(cfg.get("auto_fallback_alt_bots", True)))
        self.auto_extract = QCheckBox("Auto-extract single-book ZIP archives")
        self.auto_extract.setChecked(bool(cfg.get("auto_extract_book_zips", True)))
        self.clean_filenames = QCheckBox("Clean saved filenames (save as Author - Title.ext)")
        self.clean_filenames.setChecked(bool(cfg.get("clean_saved_filenames", False)))
        self.org_by_author = QCheckBox("Organize downloads into Author/ subfolders")
        self.org_by_author.setChecked(bool(cfg.get("organize_by_author", False)))
        self.notify_complete = QCheckBox("Flash taskbar when download queue finishes")
        self.notify_complete.setChecked(bool(cfg.get("notify_queue_complete", True)))
        self.show_topic_banner = QCheckBox("Show Channel Topic banner when connected")
        self.show_topic_banner.setChecked(bool(cfg.get("show_topic_banner", True)))
        self.show_notices_badge = QCheckBox("Show unread badge for op, service, and channel notices")
        self.show_notices_badge.setChecked(bool(cfg.get("show_notices_badge", True)))
        self.honest_ctcp = QCheckBox("Identify as 'IRC Book Fetcher' on CTCP VERSION (honest client string)")
        self.honest_ctcp.setChecked(bool(cfg.get("honest_ctcp_version", False)))

        # Optional NickServ Identify (for +R / 477 registered-nick channels)
        self._has_saved_ns_pw = bool(str(cfg.get("nickserv_password_dpapi") or "").strip())
        self._clear_ns_pw = False
        self.nickserv_enabled = QCheckBox("Identify to NickServ on connect (optional, for +R / 477 channels)")
        self.nickserv_enabled.setChecked(bool(cfg.get("nickserv_enabled", False)))
        ns_row = QHBoxLayout()
        self.nickserv_service = QLineEdit(str(cfg.get("nickserv_service") or "NickServ"))
        self.nickserv_service.setPlaceholderText("NickServ")
        self.nickserv_service.setMaximumWidth(140)
        self.nickserv_password = QLineEdit()
        self.nickserv_password.setEchoMode(QLineEdit.Password)
        self.nickserv_password.setPlaceholderText(
            "Saved (Windows DPAPI encrypted) — leave blank to keep"
            if self._has_saved_ns_pw
            else "NickServ password (encrypted locally via Windows DPAPI)"
        )
        self._clear_ns_pw_btn = QPushButton("Clear Password")
        self._clear_ns_pw_btn.setEnabled(self._has_saved_ns_pw)
        self._clear_ns_pw_btn.clicked.connect(self._on_clear_nickserv_password)
        ns_row.addWidget(self.nickserv_service)
        ns_row.addWidget(self.nickserv_password, 1)
        ns_row.addWidget(self._clear_ns_pw_btn)
        self._ns_hint = QLabel(
            "Requires Randomize Identity off + a registered Custom Nick. Password is encrypted locally with Windows DPAPI and never logged."
        )
        self._ns_hint.setObjectName("muted")
        self._ns_hint.setWordWrap(True)
        self.randomize_id.toggled.connect(self._sync_nickserv_controls)
        self.nickserv_enabled.toggled.connect(self._sync_nickserv_controls)
        self._sync_nickserv_controls()

        track_row = QHBoxLayout()
        self.track_history = QCheckBox("Mark downloaded books (✓; local log, no disk scan)")
        self.track_history.setChecked(bool(cfg.get("track_download_history", True)))
        hist_count = len(backend.store.get_downloaded_keys())
        open_log_dir_btn = QPushButton("Open Data Folder")
        open_log_dir_btn.setToolTip(f"Open data folder ({DATA_DIR})")
        open_log_dir_btn.clicked.connect(lambda: _safe_open_path(self, DATA_DIR, ensure_dir=True))
        self._wipe_log_btn = QPushButton(f"Wipe Download Log ({hist_count})")
        self._wipe_log_btn.setObjectName("dangerBtn")
        self._wipe_log_btn.setEnabled(hist_count > 0)
        self._wipe_log_btn.clicked.connect(self._clear_download_history)
        track_row.addWidget(self.track_history, 1)
        track_row.addWidget(open_log_dir_btn)
        track_row.addWidget(self._wipe_log_btn)

        search_count = backend.store.count_searches()
        search_row = QHBoxLayout()
        self._search_hist_lbl = QLabel(f"Saved past searches: {search_count}")
        self._search_hist_lbl.setObjectName("muted")
        self._wipe_searches_btn = QPushButton(f"Wipe Search History ({search_count})")
        self._wipe_searches_btn.setObjectName("dangerBtn")
        self._wipe_searches_btn.setEnabled(search_count > 0)
        self._wipe_searches_btn.clicked.connect(self._clear_search_history)
        search_row.addWidget(self._search_hist_lbl, 1)
        search_row.addWidget(self._wipe_searches_btn)

        dep_bots = list(cfg.get("deprioritized_bots") or [])
        dep_row = QHBoxLayout()
        self.dep_lbl = QLabel(f"Deprioritized bots: {len(dep_bots)}")
        self.dep_lbl.setObjectName("muted")
        reset_dep_btn = QPushButton("Reset")
        reset_dep_btn.setEnabled(bool(dep_bots))
        reset_dep_btn.clicked.connect(self._reset_deprioritized_bots)
        self._reset_dep_btn = reset_dep_btn
        dep_row.addWidget(self.dep_lbl, 1)
        dep_row.addWidget(reset_dep_btn)

        upd_row = QHBoxLayout()
        self.check_updates = QCheckBox("Check for updates on launch (via bound VPN interface)")
        self.check_updates.setChecked(bool(cfg.get("check_for_updates", True)))
        self.check_now_btn = QPushButton("Check Now")
        self.check_now_btn.clicked.connect(self._on_check_now_clicked)
        upd_row.addWidget(self.check_updates, 1)
        upd_row.addWidget(self.check_now_btn)

        is_frozen = bool(getattr(sys, "frozen", False))
        exe_dir = Path(sys.executable).resolve().parent if is_frozen else Path(__file__).resolve().parent.parent
        self._initial_portable = is_frozen and (DATA_DIR.resolve() == exe_dir.resolve())
        self.portable_mode = QCheckBox("Portable Mode (store settings && history next to the .exe)")
        self.portable_mode.setChecked(self._initial_portable)
        if not is_frozen:
            self.portable_mode.setEnabled(False)
            self.portable_mode.setToolTip("Applies to the standalone IRCBookFetcher.exe build.")
        portable_hint = QLabel(
            "Upsides: everything stays in one folder (easy USB/backup). "
            "Downsides: if you move the .exe or download a new copy into another folder, "
            "it won't see your settings unless you replace the old .exe in place. "
            "Won't work in read-only folders like Program Files."
        )
        portable_hint.setObjectName("muted")
        portable_hint.setWordWrap(True)
        body_lay.addWidget(self.use_tls)
        body_lay.addWidget(self.verify_tls)
        body_lay.addWidget(self.verify_mullvad_exit)
        body_lay.addWidget(self.randomize_id)
        body_lay.addWidget(self.auto_retry)
        body_lay.addWidget(self.auto_fallback)
        body_lay.addWidget(self.auto_extract)
        body_lay.addWidget(self.clean_filenames)
        body_lay.addWidget(self.org_by_author)
        body_lay.addWidget(self.notify_complete)
        body_lay.addWidget(self.show_topic_banner)
        body_lay.addWidget(self.show_notices_badge)
        body_lay.addWidget(self.honest_ctcp)
        body_lay.addWidget(self.nickserv_enabled)
        body_lay.addLayout(ns_row)
        body_lay.addWidget(self._ns_hint)
        body_lay.addLayout(track_row)
        body_lay.addLayout(search_row)
        body_lay.addLayout(dep_row)
        body_lay.addLayout(upd_row)
        body_lay.addWidget(self.portable_mode)
        body_lay.addWidget(portable_hint)
        body_lay.addStretch()

        scroll.setWidget(body_widget)
        root.addWidget(scroll, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        save = QPushButton("Save Settings")
        save.setObjectName("primaryBtn")
        save.clicked.connect(self._save)
        btns.addWidget(cancel)
        btns.addWidget(save)
        root.addLayout(btns)

    def _populate_interfaces(self) -> None:
        current = self.iface_combo.currentData() or self._saved_iface or INTERFACE_AUTO_VPN
        self.iface_combo.clear()
        self.iface_combo.addItem("Auto (VPN) — recommended", INTERFACE_AUTO_VPN)
        self.iface_combo.addItem("Any interface (no VPN lock)", INTERFACE_ANY)
        seen = {INTERFACE_AUTO_VPN.lower(), INTERFACE_ANY.lower()}
        for ad in list_network_interfaces():
            name = str(ad.get("name", ""))
            ip = str(ad.get("ipv4", ""))
            if name and name.lower() not in seen:
                self.iface_combo.addItem(f"{name}  ({ip})", name)
                seen.add(name.lower())
        # Always preserve saved interface name even if disconnected (qBittorrent-style)
        if str(current).lower() not in seen:
            self.iface_combo.addItem(f"{current}  (disconnected)", str(current))
        for i in range(self.iface_combo.count()):
            if str(self.iface_combo.itemData(i)).lower() == str(current).lower():
                self.iface_combo.setCurrentIndex(i)
                break

    def _on_check_now_clicked(self) -> None:
        selected_iface = str(self.iface_combo.currentData() or INTERFACE_AUTO_VPN)
        vpn = resolve_network_interface(selected_iface)
        if not vpn.connected:
            QMessageBox.warning(self, "Network Interface Locked", vpn.error or "Selected interface is disconnected.")
            return
        bind_ip = vpn.ipv4
        self.check_now_btn.setEnabled(False)
        self.check_now_btn.setText("Checking…")

        def _worker() -> None:
            res = fetch_latest_release(bind_ip)
            try:
                self.update_check_done.emit(res)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_update_check_done(self, res: dict) -> None:
        if not self.isVisible():
            return
        self.check_now_btn.setEnabled(True)
        self.check_now_btn.setText("Check Now")
        status = res.get("status")
        if status == "update":
            parent = self.parent()
            if isinstance(parent, MainWindow):
                parent._on_update_available(res)
                parent._show_update_dialog()
            else:
                QMessageBox.information(self, "Update Available", f"Version {res.get('tag_name')} is available.")
        elif status == "up_to_date":
            QMessageBox.information(self, "Up to Date", f"You're running the latest version (v{APP_VERSION}).")
        else:
            QMessageBox.warning(
                self,
                "Update Check Failed",
                f"Could not check for updates: {res.get('error') or 'network error'}",
            )

    def _clear_download_history(self) -> None:
        answer = QMessageBox.question(
            self,
            "Clear Download History?",
            "This clears the local log used for ✓ 'already downloaded' badges.\n"
            "Your downloaded files on disk are NOT touched.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        removed = self.backend.store.clear_download_history()
        self._wipe_log_btn.setText("Wipe Download Log (0)")
        self._wipe_log_btn.setEnabled(False)
        parent = self.parent()
        if isinstance(parent, MainWindow):
            parent.downloaded_keys.clear()
            parent._render_catalog()
        QMessageBox.information(
            self,
            "Download Log Wiped",
            f"Cleared {removed} entry/entries from the local download log.",
        )

    def _clear_search_history(self) -> None:
        answer = QMessageBox.question(
            self,
            "Wipe Search History?",
            "This removes all saved past searches and cached results.\n"
            "Your downloaded files and download log are NOT touched.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        removed = self.backend.store.clear_all_searches()
        self._search_hist_lbl.setText("Saved past searches: 0")
        self._wipe_searches_btn.setText("Wipe Search History (0)")
        self._wipe_searches_btn.setEnabled(False)
        parent = self.parent()
        if isinstance(parent, MainWindow):
            parent.searches = []
            parent.active_search_id = None
            parent.raw_entries = []
            parent.deduped_entries = []
            parent.entries_by_trigger.clear()
            parent.deduped_by_trigger.clear()
            parent.visible_by_trigger.clear()
            parent.selected_triggers.clear()
            parent._render_history()
            parent._render_catalog()
        QMessageBox.information(
            self,
            "Search History Wiped",
            f"Cleared {removed} saved search(es).",
        )

    def _reset_deprioritized_bots(self) -> None:
        self.backend.update_config({"deprioritized_bots": []}, recheck_vpn=False)
        self.dep_lbl.setText("Deprioritized bots: 0")
        self._reset_dep_btn.setEnabled(False)
        parent = self.parent()
        if isinstance(parent, MainWindow):
            parent._rededupe_and_render()

    def _sync_nickserv_controls(self) -> None:
        can_ns = not self.randomize_id.isChecked()
        self.nickserv_enabled.setEnabled(can_ns)
        fields_on = can_ns and self.nickserv_enabled.isChecked()
        self.nickserv_service.setEnabled(fields_on)
        self.nickserv_password.setEnabled(fields_on)
        self._clear_ns_pw_btn.setEnabled(can_ns and self._has_saved_ns_pw and not self._clear_ns_pw)

    def _on_clear_nickserv_password(self) -> None:
        self._clear_ns_pw = True
        self._has_saved_ns_pw = False
        self.nickserv_password.clear()
        self.nickserv_password.setPlaceholderText("Saved password will be cleared on Save")
        self._clear_ns_pw_btn.setEnabled(False)

    def _browse(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Choose Library Folder", self.download_dir.text())
        if chosen:
            self.download_dir.setText(chosen)

    def _save(self) -> None:
        server = self.server.text().strip()
        download_dir = self.download_dir.text().strip()
        if not server or any(ch.isspace() for ch in server):
            QMessageBox.warning(self, "Invalid Settings", "IRC Server cannot be empty or contain spaces.")
            return
        if not download_dir:
            QMessageBox.warning(self, "Invalid Settings", "Library Folder cannot be empty.")
            return

        prev = self.backend.get_config()
        new_iface = str(self.iface_combo.currentData() or INTERFACE_AUTO_VPN)
        iface_changed = str(prev.get("network_interface", INTERFACE_AUTO_VPN)) != new_iface
        if new_iface == INTERFACE_ANY and str(prev.get("network_interface", INTERFACE_AUTO_VPN)) != INTERFACE_ANY:
            answer = QMessageBox.warning(
                self,
                "Disable VPN Lock?",
                "Selecting 'Any interface' turns off VPN IP-leak protection.\n\n"
                "Your real IP address will be visible to IRC servers and file bots.\n\n"
                "Are you sure you want to continue?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return
        new_port = int(self.port.value())
        new_tls = self.use_tls.isChecked()
        new_rand = self.randomize_id.isChecked()
        new_nick = _sanitize_custom_nick(self.custom_nick.text().strip())
        new_ns_enabled = (not new_rand) and self.nickserv_enabled.isChecked()
        new_ns_service = re.sub(r"[\s\r\n\x00]+", "", self.nickserv_service.text().strip()) or "NickServ"
        typed_ns_pw = self.nickserv_password.text()
        if new_ns_enabled and not new_nick:
            QMessageBox.warning(
                self,
                "Custom Nick Required",
                "NickServ Identify requires a Custom Nick (with Randomize Identity turned off).",
            )
            return
        if new_ns_enabled and typed_ns_pw:
            try:
                new_ns_token = dpapi_protect(typed_ns_pw)
            except Exception as exc:
                QMessageBox.warning(
                    self,
                    "Credential Encryption Error",
                    f"Could not encrypt NickServ password with Windows DPAPI:\n{exc}",
                )
                return
        elif self._clear_ns_pw:
            new_ns_token = ""
        else:
            new_ns_token = str(prev.get("nickserv_password_dpapi") or "")
        target_changed = (
            str(prev.get("server", "")).strip().lower() != server.lower()
            or int(prev.get("port", 6697)) != new_port
            or bool(prev.get("use_tls", True)) != new_tls
            or (new_tls and bool(prev.get("verify_tls_cert", False)) != self.verify_tls.isChecked())
            or bool(prev.get("randomize_identity", True)) != new_rand
            or (not new_rand and _sanitize_custom_nick(str(prev.get("custom_nick", ""))) != new_nick)
            or bool(prev.get("nickserv_enabled", False)) != new_ns_enabled
            or (new_ns_enabled and str(prev.get("nickserv_service") or "NickServ") != new_ns_service)
            or bool(typed_ns_pw)
            or iface_changed
        )
        self.backend.update_config(
            {
                "server": server,
                "port": new_port,
                "channel": _sanitize_channel(self.channel.text().strip() or "#ebooks"),
                "search_prefix": self.search_prefix.text().strip() or "@search",
                "download_dir": download_dir,
                "network_interface": new_iface,
                "custom_nick": new_nick,
                "join_settle_seconds": int(self.join_settle.value()),
                "cooldown_seconds": int(self.cooldown.value()),
                "search_timeout_seconds": int(self.search_timeout.value()),
                "queue_wait_timeout_seconds": int(self.queue_timeout.value()),
                "transfer_stall_timeout_seconds": int(self.stall_timeout.value()),
                "use_tls": new_tls,
                "verify_tls_cert": self.verify_tls.isChecked(),
                "verify_mullvad_exit_ip": self.verify_mullvad_exit.isChecked(),
                "randomize_identity": new_rand,
                "auto_retry_search": self.auto_retry.isChecked(),
                "auto_fallback_alt_bots": self.auto_fallback.isChecked(),
                "auto_extract_book_zips": self.auto_extract.isChecked(),
                "clean_saved_filenames": self.clean_filenames.isChecked(),
                "organize_by_author": self.org_by_author.isChecked(),
                "notify_queue_complete": self.notify_complete.isChecked(),
                "show_topic_banner": self.show_topic_banner.isChecked(),
                "show_notices_badge": self.show_notices_badge.isChecked(),
                "honest_ctcp_version": self.honest_ctcp.isChecked(),
                "nickserv_enabled": new_ns_enabled,
                "nickserv_service": new_ns_service,
                "nickserv_password_dpapi": new_ns_token,
                "track_download_history": self.track_history.isChecked(),
                "check_for_updates": self.check_updates.isChecked(),
            }
        )
        if iface_changed:
            self.backend.loop.call_soon_threadsafe(self.backend.engine.cancel_active_transfer)
        if target_changed:
            self.backend.disconnect_irc()
        if getattr(sys, "frozen", False) and self.portable_mode.isChecked() != self._initial_portable:
            active_dl = any(
                d.get("status") in ("queued", "requesting", "waiting_bot", "downloading")
                for d in self.backend.store.list_downloads(limit=100)
            )
            if self.backend.engine.search_state.get("active") or active_dl:
                QMessageBox.warning(
                    self,
                    "Transfers Active",
                    "Please wait for or cancel active searches/downloads before toggling Portable Mode.",
                )
            else:
                self.backend.store.checkpoint()
                exe_dir = Path(sys.executable).resolve().parent
                local_root = Path(os.environ.get("LOCALAPPDATA") or Path.home())
                ok, msg = _set_portable_mode(
                    self.portable_mode.isChecked(),
                    exe_dir=exe_dir,
                    local_app_data=local_root,
                )
                if ok:
                    self.backend._pending_portable_sync = (self.portable_mode.isChecked(), exe_dir, local_root)
                    QMessageBox.information(self, "Portable Mode Updated", msg)
                else:
                    QMessageBox.warning(self, "Portable Mode Error", msg)
        self.accept()


class ChannelsDialog(QDialog):
    def __init__(self, parent: QWidget, backend: AppBackend, on_changed) -> None:
        super().__init__(parent)
        self.backend = backend
        self.on_changed = on_changed
        self.setWindowTitle("Saved Channels")
        self.setMinimumSize(640, 380)
        _apply_dark_titlebar(self, dark=(getattr(parent, "theme", THEME_DARK) == THEME_DARK))

        cfg = backend.get_config()
        self.channels: List[dict] = [dict(c) for c in cfg.get("saved_channels", [])]

        outer = QHBoxLayout(self)
        outer.setContentsMargins(18, 18, 18, 18)
        outer.setSpacing(16)

        left = QVBoxLayout()
        lbl = QLabel("SAVED PRESETS")
        lbl.setObjectName("sectionLabel")
        left.addWidget(lbl)
        self.list_widget = QListWidget()
        self.list_widget.currentRowChanged.connect(self._on_select)
        left.addWidget(self.list_widget, 1)

        lbtns = QHBoxLayout()
        new_btn = QPushButton("New")
        new_btn.clicked.connect(self._new)
        del_btn = QPushButton("Delete")
        del_btn.setObjectName("dangerBtn")
        del_btn.clicked.connect(self._delete)
        lbtns.addWidget(new_btn)
        lbtns.addWidget(del_btn)
        left.addLayout(lbtns)
        outer.addLayout(left, 2)

        right = QVBoxLayout()
        form = QFormLayout()
        form.setSpacing(10)
        self.name = QLineEdit()
        self.server = QLineEdit()
        self.port = _NoWheelSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(6697)
        self.channel = QLineEdit()
        self.prefix = QLineEdit("@search")
        self.use_tls = QCheckBox("Use TLS")
        self.verify_tls = QCheckBox("Verify TLS certificate (recommended; turn off for self-signed IRC)")

        form.addRow("Preset Name", self.name)
        form.addRow("IRC Server", self.server)
        form.addRow("Port", self.port)
        form.addRow("Channel", self.channel)
        form.addRow("Search Command", self.prefix)
        right.addLayout(form)
        right.addWidget(self.use_tls)
        right.addWidget(self.verify_tls)
        right.addStretch()

        rbtns = QHBoxLayout()
        rbtns.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        save_btn = QPushButton("Save Preset")
        save_btn.setObjectName("primaryBtn")
        save_btn.clicked.connect(self._save)
        rbtns.addWidget(close_btn)
        rbtns.addWidget(save_btn)
        right.addLayout(rbtns)
        outer.addLayout(right, 3)

        self._refresh()

    def _refresh(self) -> None:
        self.list_widget.clear()
        for c in self.channels:
            self.list_widget.addItem(c.get("name") or f"{c.get('server')} {c.get('channel')}")

    def _on_select(self, row: int) -> None:
        if row < 0 or row >= len(self.channels):
            return
        c = self.channels[row]
        self.name.setText(str(c.get("name", "")))
        self.server.setText(str(c.get("server", "")))
        self.port.setValue(int(c.get("port", 6697)))
        self.channel.setText(str(c.get("channel", "#ebooks")))
        self.prefix.setText(str(c.get("search_prefix", "@search")))
        self.use_tls.setChecked(bool(c.get("use_tls", True)))
        self.verify_tls.setChecked(bool(c.get("verify_tls_cert", False)))

    def _new(self) -> None:
        self.list_widget.setCurrentRow(-1)
        self.name.clear()
        self.server.clear()
        self.port.setValue(6697)
        self.channel.setText("#")
        self.prefix.setText("@search")
        self.use_tls.setChecked(True)
        self.verify_tls.setChecked(True)

    def _save(self) -> None:
        srv = self.server.text().strip()
        chan = self.channel.text().strip()
        if not srv or any(ch.isspace() for ch in srv):
            QMessageBox.warning(self, "Missing Fields", "A valid Server (no spaces) is required.")
            return
        if not chan or chan == "#":
            QMessageBox.warning(self, "Missing Fields", "A valid Channel name (e.g. #ebooks) is required.")
            return
        chan = _sanitize_channel(chan)
        preset = {
            "name": self.name.text().strip() or f"{srv} {chan}",
            "server": srv,
            "port": int(self.port.value()),
            "channel": chan,
            "search_prefix": self.prefix.text().strip() or "@search",
            "use_tls": self.use_tls.isChecked(),
            "verify_tls_cert": self.verify_tls.isChecked(),
        }
        row = self.list_widget.currentRow()
        if 0 <= row < len(self.channels):
            self.channels[row] = preset
        else:
            self.channels.append(preset)
        self.backend.update_config({"saved_channels": list(self.channels)}, recheck_vpn=False)
        self._refresh()
        self.on_changed(preset)

    def _delete(self) -> None:
        row = self.list_widget.currentRow()
        if row < 0:
            return
        if len(self.channels) <= 1:
            QMessageBox.information(self, "Keep One Preset", "At least one saved channel is required.")
            return
        del self.channels[row]
        self.backend.update_config({"saved_channels": list(self.channels)}, recheck_vpn=False)
        self._refresh()
        self.on_changed(None)


class AltBotsDialog(QDialog):
    def __init__(self, parent: QWidget, primary: dict, on_download) -> None:
        super().__init__(parent)
        self.copies = [primary] + list(primary.get("alt_entries") or [])
        self.on_download = on_download
        self.setWindowTitle("Alternate Bot Copies")
        self.resize(760, 320)
        _apply_dark_titlebar(self, dark=(getattr(parent, "theme", THEME_DARK) == THEME_DARK))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        title = QLabel(f"{primary.get('title', '')}  ·  {len(self.copies)} copies")
        title.setStyleSheet("font-size: 11pt; font-weight: 700;")
        layout.addWidget(title)

        self.table = QTableWidget(len(self.copies), 4)
        self.table.setHorizontalHeaderLabels(["Bot", "Format", "Size", "Raw Trigger"])
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.Stretch)

        for r, c in enumerate(self.copies):
            self.table.setRowHeight(r, 32)
            self.table.setItem(r, 0, QTableWidgetItem(str(c.get("bot", ""))))
            self.table.setItem(r, 1, QTableWidgetItem(str(c.get("format", ""))))
            sz = QTableWidgetItem(str(c.get("size_text") or "—"))
            sz.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(r, 2, sz)
            self.table.setItem(r, 3, QTableWidgetItem(str(c.get("raw_trigger", ""))))
        if self.copies:
            self.table.selectRow(0)
        self.table.cellDoubleClicked.connect(lambda _r, _c: self._dl())
        layout.addWidget(self.table, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)
        dl_btn = QPushButton("Download Selected Copy")
        dl_btn.setObjectName("primaryBtn")
        dl_btn.clicked.connect(self._dl)
        btns.addWidget(close_btn)
        btns.addWidget(dl_btn)
        layout.addLayout(btns)

    def _dl(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self.copies):
            self.on_download(self.copies[row])
            self.accept()


class MainWindow(QMainWindow):
    _sha_verify_done = Signal(object, object, str, str, object, str)

    def __init__(self, *, allow_update_check: bool = True, smoke_test: bool = False) -> None:
        super().__init__()
        self._smoke_test = smoke_test
        self._update_info: Optional[dict] = None
        self._sha_verify_done.connect(self._on_sha_verify_done)
        self.bridge = EventBridge()
        self.bridge.event_received.connect(self._handle_event)
        self.backend = AppBackend(
            self.bridge.event_received.emit,
            allow_update_check=allow_update_check,
            smoke_test=smoke_test,
        )

        self.searches: List[dict] = []
        self.active_search_id: Optional[int] = None
        self.raw_entries: List[dict] = []
        self.deduped_entries: List[dict] = []
        self.visible_entries: List[dict] = []
        self.entries_by_trigger: Dict[str, dict] = {}
        self.deduped_by_trigger: Dict[str, dict] = {}
        self.visible_by_trigger: Dict[str, dict] = {}
        self.downloaded_keys: Set[str] = set()
        self._prev_active_dl_count: int = 0
        self._prev_done_dl_count: int = 0
        self.selected_triggers: Set[str] = set()
        self.downloads: List[dict] = []
        self.progress_map: Dict[int, dict] = {}
        self.cooldown_remaining: int = 0
        self.format_filter: str = "ALL"
        self.sort_stack: List[Tuple[str, str]] = [("title", "asc")]
        self._heading_map = {1: "title", 2: "author", 3: "format", 4: "size", 5: "bot"}
        self._heading_labels = {1: "Title", 2: "Author", 3: "Format", 4: "Size", 5: "Bot"}
        self._search_started_at: Optional[float] = None
        self._search_stage_text: str = STAGE_LABELS["idle"]
        self.channel_notices: List[dict] = []
        self.unread_notices: int = 0
        self._current_topic_info: Optional[dict] = None
        self._dismissed_topic_key: Optional[Tuple[str, str]] = None
        self._topic_expanded: bool = False
        self._active_alert: Optional[dict] = None
        self._notices_tab_index: int = 1

        self.setWindowTitle("IRC Book Fetcher")
        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))

        cfg_init = self.backend.get_config()
        scr = QApplication.primaryScreen()
        screen_w = scr.availableGeometry().width() if scr is not None else 1280
        screen_h = scr.availableGeometry().height() if scr is not None else 800
        saved_w = int(cfg_init.get("window_width") or 0)
        saved_h = int(cfg_init.get("window_height") or 0)
        if saved_w >= 880 and saved_h >= 600:
            w = min(screen_w, max(880, saved_w))
            h = min(screen_h, max(600, saved_h))
        else:
            w = min(1240, max(960, int(screen_w * 0.85)))
            h = min(820, max(640, int(screen_h * 0.85)))
        self.resize(w, h)
        self.setMinimumSize(880, 600)
        self.theme: str = _normalize_theme(cfg_init.get("theme", THEME_DARK))
        _apply_dark_titlebar(self, dark=(self.theme == THEME_DARK))

        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(120)
        self._filter_timer.timeout.connect(self._render_catalog)

        self._build_ui()
        self._apply_theme(self.theme, persist=False, initial=True)
        self._bind_shortcuts()
        self._load_initial_data()

        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(500)
        self._elapsed_timer.timeout.connect(self._tick_elapsed)
        self._elapsed_timer.start()

    def _build_ui(self) -> None:
        self.canvas = ThemedCanvas(self.theme)
        self.setCentralWidget(self.canvas)

        main = QVBoxLayout(self.canvas)
        main.setContentsMargins(16, 14, 16, 8)
        main.setSpacing(10)

        # ================= ROW 1: COMPACT HEADER BAR =================
        hdr_bar = QHBoxLayout()
        hdr_bar.setSpacing(8)

        badge = QLabel("B")
        badge.setObjectName("brandBadge")
        badge.setFixedSize(28, 28)
        badge.setAlignment(Qt.AlignCenter)
        hdr_bar.addWidget(badge)

        title = QLabel("IRC Book Fetcher")
        title.setObjectName("brandTitle")
        hdr_bar.addWidget(title)

        hdr_bar.addSpacing(6)

        self.vpn_pill = QLabel("● Checking VPN…")
        self.vpn_pill.setObjectName("statusPillErr")
        hdr_bar.addWidget(self.vpn_pill)

        self.irc_pill = QLabel("● IRC Idle")
        self.irc_pill.setObjectName("statusPill")
        hdr_bar.addWidget(self.irc_pill)

        self.notices_pill = QPushButton("Notices (0)")
        self.notices_pill.setObjectName("noticesPill")
        self.notices_pill.setCursor(Qt.PointingHandCursor)
        self.notices_pill.setToolTip("Open Channel Notices & Announcements")
        self.notices_pill.setVisible(False)
        self.notices_pill.clicked.connect(self._open_notices_tab)
        hdr_bar.addWidget(self.notices_pill)

        hdr_bar.addStretch()

        self.channel_combo = QComboBox()
        self.channel_combo.setMinimumWidth(165)
        self.channel_combo.currentIndexChanged.connect(self._on_channel_combo_changed)
        hdr_bar.addWidget(self.channel_combo)

        manage_btn = QPushButton("Channels…")
        manage_btn.clicked.connect(self._open_channels_dialog)
        hdr_bar.addWidget(manage_btn)

        folder_btn = QPushButton("Open Folder")
        folder_btn.clicked.connect(self._open_folder)
        hdr_bar.addWidget(folder_btn)

        settings_btn = QPushButton("Settings")
        settings_btn.clicked.connect(self._open_settings)
        hdr_bar.addWidget(settings_btn)

        self.theme_btn = QPushButton("☀ Light" if self.theme == THEME_DARK else "☾ Dark")
        self.theme_btn.setToolTip("Switch between Dark and Light themes")
        self.theme_btn.clicked.connect(self._toggle_theme)
        hdr_bar.addWidget(self.theme_btn)

        main.addLayout(hdr_bar)

        # VPN Locked Banner (shown only when disconnected)
        self.vpn_banner = QFrame()
        self.vpn_banner.setObjectName("vpnBanner")
        vb = QHBoxLayout(self.vpn_banner)
        vb.setContentsMargins(14, 8, 14, 8)
        self.vpn_banner_lbl = QLabel("Outbound traffic locked: bound network interface is disconnected.")
        self.vpn_banner_lbl.setStyleSheet("color: #fecaca; font-weight: 600;")
        vb.addWidget(self.vpn_banner_lbl, 1)
        pick_btn = QPushButton("Pick Adapter…")
        pick_btn.clicked.connect(self._open_settings)
        vb.addWidget(pick_btn)
        recheck_btn = QPushButton("Recheck VPN")
        recheck_btn.clicked.connect(self.backend.recheck_vpn)
        vb.addWidget(recheck_btn)
        self.vpn_banner.setVisible(False)
        main.addWidget(self.vpn_banner)

        # Channel Alert Banner (KICK / BAN / +R / +i / Op Warning — never hidden by topic toggle)
        self.alert_banner = QFrame()
        self.alert_banner.setObjectName("alertBanner")
        ab = QHBoxLayout(self.alert_banner)
        ab.setContentsMargins(14, 8, 14, 8)
        ab.setSpacing(8)
        self.alert_banner_lbl = QLabel("")
        self.alert_banner_lbl.setTextFormat(Qt.PlainText)
        self.alert_banner_lbl.setWordWrap(True)
        ab.addWidget(self.alert_banner_lbl, 1)
        alert_view_btn = QPushButton("View Notices")
        alert_view_btn.clicked.connect(self._open_notices_tab)
        ab.addWidget(alert_view_btn)
        alert_ack_btn = QPushButton("Acknowledge & Clear")
        alert_ack_btn.clicked.connect(self._acknowledge_channel_alert)
        ab.addWidget(alert_ack_btn)
        self.alert_banner.setVisible(False)
        main.addWidget(self.alert_banner)

        # Subtle Collapsible/Dismissible Channel Topic Banner
        self.topic_banner = QFrame()
        self.topic_banner.setObjectName("topicBanner")
        tb = QHBoxLayout(self.topic_banner)
        tb.setContentsMargins(12, 6, 10, 6)
        tb.setSpacing(8)
        self.topic_lbl = QLabel("")
        self.topic_lbl.setTextFormat(Qt.PlainText)
        self.topic_lbl.setWordWrap(False)
        self.topic_lbl.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        tb.addWidget(self.topic_lbl, 1)
        self.topic_expand_btn = QPushButton("Expand")
        self.topic_expand_btn.setToolTip("Expand or collapse full channel topic")
        self.topic_expand_btn.clicked.connect(self._toggle_topic_expand)
        tb.addWidget(self.topic_expand_btn)
        topic_notices_btn = QPushButton("Notices")
        topic_notices_btn.setToolTip("View channel topics, MOTD, and op announcements")
        topic_notices_btn.clicked.connect(self._open_notices_tab)
        tb.addWidget(topic_notices_btn)
        topic_dismiss_btn = QPushButton("✕")
        topic_dismiss_btn.setFixedWidth(28)
        topic_dismiss_btn.setToolTip("Dismiss banner until topic or channel changes")
        topic_dismiss_btn.clicked.connect(self._dismiss_topic_banner)
        tb.addWidget(topic_dismiss_btn)
        self.topic_banner.setVisible(False)
        main.addWidget(self.topic_banner)

        # ================= ROW 2: SEARCH BAR CARD =================
        search_card = QFrame()
        search_card.setObjectName("card")
        sc = QVBoxLayout(search_card)
        sc.setContentsMargins(12, 10, 12, 10)
        sc.setSpacing(6)

        srow = QHBoxLayout()
        srow.setSpacing(8)
        self.search_input = QLineEdit()
        self.search_input.setObjectName("heroSearch")
        self.search_input.setPlaceholderText("Search authors, titles, or series…  (Ctrl+L)")
        self.search_input.returnPressed.connect(self._on_search)
        srow.addWidget(self.search_input, 1)

        self.search_btn = QPushButton("Search")
        self.search_btn.setObjectName("heroSearchBtn")
        self.search_btn.clicked.connect(self._on_search)
        srow.addWidget(self.search_btn)

        self.cancel_search_btn = QPushButton("Cancel")
        self.cancel_search_btn.setObjectName("dangerBtn")
        self.cancel_search_btn.clicked.connect(self.backend.cancel_search)
        self.cancel_search_btn.setVisible(False)
        srow.addWidget(self.cancel_search_btn)

        self.history_combo = QComboBox()
        self.history_combo.setMinimumWidth(185)
        self.history_combo.setPlaceholderText("Past searches…")
        self.history_combo.currentIndexChanged.connect(self._on_history_combo_changed)
        srow.addWidget(self.history_combo)

        del_search_btn = QPushButton("✕")
        del_search_btn.setFixedWidth(34)
        del_search_btn.setToolTip("Delete selected past search")
        del_search_btn.clicked.connect(self._delete_current_search)
        srow.addWidget(del_search_btn)
        sc.addLayout(srow)

        st_row = QHBoxLayout()
        st_row.setSpacing(10)
        self.status_lbl = QLabel(STAGE_LABELS["idle"])
        self.status_lbl.setObjectName("muted")
        st_row.addWidget(self.status_lbl)
        self.notice_lbl = QLabel("")
        self.notice_lbl.setTextFormat(Qt.PlainText)
        self.notice_lbl.setObjectName("noticeOk")
        self.notice_lbl.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.notice_lbl.setWordWrap(True)
        st_row.addWidget(self.notice_lbl, 1)
        self.try_other_chan_btn = QPushButton("")
        self.try_other_chan_btn.setObjectName("highlightPromptBtn")
        self.try_other_chan_btn.setCursor(Qt.PointingHandCursor)
        self.try_other_chan_btn.setVisible(False)
        self.try_other_chan_btn.clicked.connect(self._on_try_other_channel)
        st_row.addWidget(self.try_other_chan_btn)
        sc.addLayout(st_row)

        main.addWidget(search_card)

        # ================= ROW 3 & 4: CATALOG + BOTTOM DRAWER =================
        splitter = QSplitter(Qt.Vertical)
        splitter.setChildrenCollapsible(False)

        # ---- Catalog Section ----
        cat_box = QWidget()
        cat_lay = QVBoxLayout(cat_box)
        cat_lay.setContentsMargins(0, 2, 0, 0)
        cat_lay.setSpacing(7)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter results… (multi-word, Ctrl+F)")
        self.filter_input.textChanged.connect(lambda _t: self._filter_timer.start())
        toolbar.addWidget(self.filter_input, 1)

        self.format_combo = QComboBox()
        self.format_combo.setMinimumWidth(115)
        for key, label in (
            ("ALL", "All Formats"),
            ("EPUB", "EPUB"),
            ("EPUB (DIRECT)", "EPUB (Direct)"),
            ("PDF", "PDF"),
            ("MOBI", "MOBI"),
            ("AZW3", "AZW3"),
            ("AUDIO", "Audio"),
            ("OTHER", "Other"),
        ):
            self.format_combo.addItem(label, key)
        self.format_combo.currentIndexChanged.connect(self._on_format_combo_changed)
        toolbar.addWidget(self.format_combo)

        self.bot_combo = QComboBox()
        self.bot_combo.setMinimumWidth(120)
        self.bot_combo.addItem("All Bots")
        self.bot_combo.currentTextChanged.connect(self._on_bot_or_dedupe_changed)
        toolbar.addWidget(self.bot_combo)

        self.dedupe_cb = QCheckBox("Deduplicate")
        self.dedupe_cb.setChecked(True)
        self.dedupe_cb.toggled.connect(self._on_bot_or_dedupe_changed)
        toolbar.addWidget(self.dedupe_cb)

        self.count_badge = QLabel("0 books")
        self.count_badge.setObjectName("countBadge")
        toolbar.addWidget(self.count_badge)

        sel_all_btn = QPushButton("Select All")
        sel_all_btn.clicked.connect(self._select_all_visible)
        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self._clear_selection)
        self.download_btn = QPushButton("Download Selected (0)")
        self.download_btn.setObjectName("primaryBtn")
        self.download_btn.setEnabled(False)
        self.download_btn.clicked.connect(self._enqueue_selected)
        toolbar.addWidget(sel_all_btn)
        toolbar.addWidget(clear_btn)
        toolbar.addWidget(self.download_btn)
        cat_lay.addLayout(toolbar)

        # Catalog Table
        self.catalog_table = QTableWidget(0, 6)
        self.catalog_table.verticalHeader().setVisible(False)
        self.catalog_table.setAlternatingRowColors(True)
        self.catalog_table.setShowGrid(False)
        self.catalog_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.catalog_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.catalog_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.catalog_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.catalog_table.customContextMenuRequested.connect(self._on_catalog_context_menu)
        self.catalog_table.cellClicked.connect(self._on_catalog_cell_clicked)
        self.catalog_table.currentCellChanged.connect(self._on_catalog_current_changed)

        hdr = self.catalog_table.horizontalHeader()
        hdr.setHighlightSections(False)
        hdr.setSectionsClickable(True)
        hdr.sectionClicked.connect(self._on_header_clicked)
        hdr.setSectionResizeMode(0, QHeaderView.Fixed)
        self.catalog_table.setColumnWidth(0, 38)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.Interactive)
        self.catalog_table.setColumnWidth(2, 210)
        hdr.setSectionResizeMode(3, QHeaderView.Fixed)
        self.catalog_table.setColumnWidth(3, 96)
        hdr.setSectionResizeMode(4, QHeaderView.Fixed)
        self.catalog_table.setColumnWidth(4, 90)
        hdr.setSectionResizeMode(5, QHeaderView.Interactive)
        self.catalog_table.setColumnWidth(5, 140)
        self.catalog_table.setHorizontalHeaderItem(0, QTableWidgetItem(""))
        self._update_sort_headings()
        cat_lay.addWidget(self.catalog_table, 1)

        self.trigger_bar = QLabel("Tip: Click headers to stack sorts (e.g. Bot, then Title) · Right-click a row for alternate bots.")
        self.trigger_bar.setObjectName("triggerBar")
        cat_lay.addWidget(self.trigger_bar)

        splitter.addWidget(cat_box)

        # ---- Bottom Tabbed Drawer ----
        self.tabs = QTabWidget()

        dl_tab = QWidget()
        dl_lay = QVBoxLayout(dl_tab)
        dl_lay.setContentsMargins(10, 8, 10, 8)
        dl_lay.setSpacing(6)

        dl_top = QHBoxLayout()
        self.cooldown_lbl = QLabel("")
        self.cooldown_lbl.setObjectName("muted")
        dl_top.addWidget(self.cooldown_lbl)
        dl_top.addStretch()
        retry_btn = QPushButton("Retry Failed")
        retry_btn.clicked.connect(self._retry_selected_download)
        cancel_dl_btn = QPushButton("Cancel Selected")
        cancel_dl_btn.clicked.connect(self._cancel_selected_download)
        disc_btn = QPushButton("Disconnect IRC")
        disc_btn.clicked.connect(self.backend.disconnect_irc)
        clear_dl_btn = QPushButton("Clear Finished")
        clear_dl_btn.clicked.connect(self.backend.clear_finished_downloads)
        dl_top.addWidget(retry_btn)
        dl_top.addWidget(cancel_dl_btn)
        dl_top.addWidget(disc_btn)
        dl_top.addWidget(clear_dl_btn)
        dl_lay.addLayout(dl_top)

        self.active_bar = QProgressBar()
        self.active_bar.setRange(0, 100)
        self.active_bar.setValue(0)
        self.active_bar.setTextVisible(False)
        dl_lay.addWidget(self.active_bar)

        self.dl_table = QTableWidget(0, 5)
        self.dl_table.setHorizontalHeaderLabels(["Book", "Bot", "Status", "Progress", "Saved Path / Notice / Error"])
        self.dl_table.verticalHeader().setVisible(False)
        self.dl_table.setAlternatingRowColors(True)
        self.dl_table.setShowGrid(False)
        self.dl_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.dl_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.dl_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.dl_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.dl_table.customContextMenuRequested.connect(self._on_download_context_menu)
        self.dl_table.cellDoubleClicked.connect(self._on_download_double_click)
        dhdr = self.dl_table.horizontalHeader()
        dhdr.setHighlightSections(False)
        dhdr.setSectionResizeMode(0, QHeaderView.Interactive)
        self.dl_table.setColumnWidth(0, 260)
        dhdr.setSectionResizeMode(1, QHeaderView.Fixed)
        self.dl_table.setColumnWidth(1, 115)
        dhdr.setSectionResizeMode(2, QHeaderView.Fixed)
        self.dl_table.setColumnWidth(2, 110)
        dhdr.setSectionResizeMode(3, QHeaderView.Interactive)
        self.dl_table.setColumnWidth(3, 255)
        dhdr.setSectionResizeMode(4, QHeaderView.Stretch)
        dl_lay.addWidget(self.dl_table, 1)

        self.tabs.addTab(dl_tab, "Download Queue")

        notices_tab = QWidget()
        notices_lay = QVBoxLayout(notices_tab)
        notices_lay.setContentsMargins(10, 8, 10, 8)
        notices_lay.setSpacing(6)
        notices_top = QHBoxLayout()
        notices_top.setSpacing(8)
        notices_filter_lbl = QLabel("Filter:")
        notices_filter_lbl.setObjectName("muted")
        notices_top.addWidget(notices_filter_lbl)
        self.notices_filter_combo = QComboBox()
        self.notices_filter_combo.setMinimumWidth(165)
        for key, label in (
            ("all", "All Notices"),
            ("topic", "Topic & Rules"),
            ("ops", "Ops & Services"),
            ("alert", "Alerts & Warnings"),
            ("motd", "Server & MOTD"),
            ("bot", "Bot Notices"),
        ):
            self.notices_filter_combo.addItem(label, key)
        self.notices_filter_combo.currentIndexChanged.connect(self._render_notices)
        notices_top.addWidget(self.notices_filter_combo)
        notices_top.addStretch()
        mark_read_btn = QPushButton("Mark Read")
        mark_read_btn.clicked.connect(self._mark_notices_read)
        copy_notices_btn = QPushButton("Copy")
        copy_notices_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.notices_view.toPlainText()))
        clear_notices_btn = QPushButton("Clear")
        clear_notices_btn.clicked.connect(self._clear_notices)
        notices_top.addWidget(mark_read_btn)
        notices_top.addWidget(copy_notices_btn)
        notices_top.addWidget(clear_notices_btn)
        notices_lay.addLayout(notices_top)
        self.notices_view = QPlainTextEdit()
        self.notices_view.setObjectName("logView")
        self.notices_view.setReadOnly(True)
        self.notices_view.setMaximumBlockCount(400)
        self.notices_view.setPlaceholderText(
            "Channel topics, server MOTD, op announcements, ChanServ/NickServ messages, and warnings will appear here."
        )
        notices_lay.addWidget(self.notices_view, 1)
        self._notices_tab_index = self.tabs.addTab(notices_tab, "Notices")
        self.tabs.currentChanged.connect(self._on_tab_changed)

        log_tab = QWidget()
        log_lay = QVBoxLayout(log_tab)
        log_lay.setContentsMargins(10, 8, 10, 8)
        log_lay.setSpacing(6)
        log_top = QHBoxLayout()
        log_top.addStretch()
        copy_log_btn = QPushButton("Copy Log")
        copy_log_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.log_view.toPlainText()))
        clear_log_btn = QPushButton("Clear Log")
        clear_log_btn.clicked.connect(lambda: self.log_view.clear())
        log_top.addWidget(copy_log_btn)
        log_top.addWidget(clear_log_btn)
        log_lay.addLayout(log_top)
        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("logView")
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(300)
        log_lay.addWidget(self.log_view, 1)
        self.tabs.addTab(log_tab, "Activity Log")

        splitter.addWidget(self.tabs)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([500, 195])

        main.addWidget(splitter, 1)

        footer = QHBoxLayout()
        footer.setContentsMargins(0, 0, 0, 0)
        self.update_btn = QPushButton("")
        self.update_btn.setObjectName("updatePill")
        self.update_btn.setCursor(Qt.PointingHandCursor)
        self.update_btn.setVisible(False)
        self.update_btn.clicked.connect(self._show_update_dialog)
        footer.addWidget(self.update_btn)
        footer.addStretch()
        ver_lbl = QLabel(f"v{APP_VERSION}")
        ver_lbl.setObjectName("versionLabel")
        ver_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        footer.addWidget(ver_lbl)
        main.addLayout(footer)

    def _show_update_dialog(self) -> None:
        info = self._update_info or {}
        latest = info.get("tag_name", "newer version")
        url = str(info.get("html_url") or GITHUB_RELEASES_URL)
        exe_url = str(info.get("exe_url") or url)
        sha_url = str(info.get("sha_url") or "")
        notes_md = str(info.get("body") or "").strip() or "_No release notes provided._"

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Update Available — {latest}")
        dlg.setMinimumSize(540, 420)
        _apply_dark_titlebar(dlg, dark=(self.theme == THEME_DARK))
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        msg = QLabel(
            f"<b>IRC Book Fetcher {html.escape(str(latest))} is available</b> (you're running v{html.escape(APP_VERSION)}).<br>"
            f"Your settings and history are stored in <code>{html.escape(str(DATA_DIR))}</code>."
        )
        msg.setWordWrap(True)
        lay.addWidget(msg)

        notes_lbl = QLabel("WHAT'S CHANGED")
        notes_lbl.setObjectName("sectionLabel")
        lay.addWidget(notes_lbl)

        notes_view = QTextBrowser()
        notes_view.setOpenExternalLinks(False)
        notes_view.anchorClicked.connect(
            lambda qurl: webbrowser.open(qurl.toString()) if qurl.scheme().lower() == "https" else None
        )
        notes_view.setMarkdown(notes_md)
        notes_view.setStyleSheet(
            "QTextBrowser { background-color: rgba(16,16,20,180); border: 1px solid #3f3f48; border-radius: 6px; padding: 8px; }"
            if self.theme == THEME_DARK
            else "QTextBrowser { background-color: rgba(255,255,255,220); border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px; color: #0f2429; }"
        )
        lay.addWidget(notes_view, 1)

        tip = QLabel("To update, download the new <b>IRCBookFetcher.exe</b> and replace your old copy.")
        tip.setObjectName("muted")
        tip.setWordWrap(True)
        lay.addWidget(tip)

        btns = QHBoxLayout()
        open_app_btn = QPushButton("Open App Folder")
        app_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
        open_app_btn.clicked.connect(lambda: _safe_open_path(dlg, app_dir, ensure_dir=False))
        verify_btn = QPushButton("Verify Downloaded .exe…")
        verify_btn.clicked.connect(lambda: self._verify_exe_sha256(dlg, sha_url, verify_btn))
        open_rel_btn = QPushButton("GitHub Release")
        open_rel_btn.clicked.connect(lambda: webbrowser.open(url))
        dl_btn = QPushButton("Download IRCBookFetcher.exe")
        dl_btn.setObjectName("primaryBtn")
        dl_btn.clicked.connect(lambda: webbrowser.open(exe_url))
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dlg.accept)
        btns.addWidget(open_app_btn)
        btns.addWidget(verify_btn)
        btns.addWidget(open_rel_btn)
        btns.addStretch()
        btns.addWidget(close_btn)
        btns.addWidget(dl_btn)
        lay.addLayout(btns)
        dlg.exec()

    def _verify_exe_sha256(self, parent_dlg: QDialog, sha_url: str, verify_btn: QPushButton) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            parent_dlg,
            "Select Downloaded IRCBookFetcher.exe",
            str(Path.home() / "Downloads"),
            "Executables (*.exe)",
        )
        if not chosen:
            return
        verify_btn.setEnabled(False)
        verify_btn.setText("Verifying…")
        bind_ip = self.backend.vpn_status.ipv4 if self.backend.vpn_status.connected else None

        def _worker() -> None:
            try:
                h = hashlib.sha256()
                with open(chosen, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        h.update(chunk)
                digest = h.hexdigest()
            except OSError as exc:
                self._sha_verify_done.emit(parent_dlg, verify_btn, chosen, "", None, f"Could not read file: {exc}")
                return
            expected = fetch_sha256_expected(sha_url, bind_ip) if (sha_url and self.backend.vpn_status.connected) else None
            self._sha_verify_done.emit(parent_dlg, verify_btn, chosen, digest, expected, "")

        threading.Thread(target=_worker, daemon=True).start()

    def _on_sha_verify_done(
        self,
        parent_dlg: QDialog,
        verify_btn: QPushButton,
        chosen: str,
        digest: str,
        expected: Optional[str],
        err: str,
    ) -> None:
        try:
            if verify_btn is not None:
                verify_btn.setEnabled(True)
                verify_btn.setText("Verify Downloaded .exe…")
            if parent_dlg is None or not parent_dlg.isVisible():
                return
        except RuntimeError:
            return
        sha_url = str((self._update_info or {}).get("sha_url") or "")
        if err:
            QMessageBox.warning(parent_dlg, "Read Error", err)
            return
        msg = QMessageBox(parent_dlg)
        msg.setWindowTitle("SHA-256 Verification")
        if expected and digest.lower() == expected.lower():
            msg.setIcon(QMessageBox.Information)
            msg.setText(f"MATCH ✓ — {Path(chosen).name}")
            msg.setInformativeText(f"Verified against SHA256SUMS.txt:\n{digest}")
        elif expected:
            msg.setIcon(QMessageBox.Critical)
            msg.setText(f"MISMATCH ✕ — {Path(chosen).name}")
            msg.setInformativeText(f"Local:    {digest}\nExpected: {expected}\n\nDo NOT run this file.")
        else:
            msg.setIcon(QMessageBox.Information)
            msg.setText(f"File: {Path(chosen).name}")
            msg.setInformativeText(
                f"SHA-256:\n{digest}\n\nCompare against SHA256SUMS.txt on the GitHub Release page."
            )
        msg.setTextInteractionFlags(Qt.TextSelectableByMouse)
        copy_btn = msg.addButton("Copy Hash", QMessageBox.ActionRole)
        open_sha_btn = msg.addButton("Open SHA256SUMS.txt", QMessageBox.ActionRole) if sha_url else None
        msg.addButton(QMessageBox.Close)
        msg.exec()
        clicked = msg.clickedButton()
        if clicked is copy_btn:
            QApplication.clipboard().setText(digest)
        elif open_sha_btn is not None and clicked is open_sha_btn:
            webbrowser.open(sha_url)

    def _toggle_theme(self) -> None:
        next_theme = THEME_LIGHT if self.theme == THEME_DARK else THEME_DARK
        self._apply_theme(next_theme, persist=True)

    def _apply_theme(self, theme: str, *, persist: bool = True, initial: bool = False) -> None:
        self.theme = _normalize_theme(theme)
        is_light = self.theme == THEME_LIGHT
        qapp = QApplication.instance()
        if qapp is not None:
            qapp.setStyleSheet(_theme_stylesheet(self.theme))
        if not initial:
            self.canvas.set_theme(self.theme)
        self.theme_btn.setText("☾ Dark" if is_light else "☀ Light")
        self.vpn_banner_lbl.setStyleSheet(
            "color: #991b1b; font-weight: 600;" if is_light else "color: #fecaca; font-weight: 600;"
        )
        self._style_etiquette_banners()
        _apply_dark_titlebar(self, dark=not is_light)
        if persist:
            self.backend.update_config({"theme": self.theme}, recheck_vpn=False)
        if not initial:
            self._render_catalog()
            self._render_downloads()

    def _bind_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+L"), self, activated=lambda: (self.search_input.setFocus(), self.search_input.selectAll()))
        QShortcut(QKeySequence("Ctrl+F"), self, activated=lambda: (self.filter_input.setFocus(), self.filter_input.selectAll()))
        QShortcut(QKeySequence("Escape"), self, activated=self._clear_selection)
        QShortcut(QKeySequence("Space"), self.catalog_table, activated=self._toggle_current_row)

    def _load_initial_data(self) -> None:
        self._render_channels()
        self._render_vpn(self.backend.vpn_status.to_dict())
        self._render_irc(self.backend.engine.irc.status_dict())
        saved_fmt = str(self.backend.get_config().get("default_format_filter", "ALL") or "ALL")
        self.format_combo.blockSignals(True)
        matched_idx = 0
        for idx in range(self.format_combo.count()):
            if str(self.format_combo.itemData(idx)) == saved_fmt:
                matched_idx = idx
                break
        self.format_combo.setCurrentIndex(matched_idx)
        self.format_filter = str(self.format_combo.itemData(matched_idx) or "ALL")
        self.format_combo.blockSignals(False)
        self.downloaded_keys = self.backend.store.get_downloaded_keys()
        self.searches = self.backend.store.list_searches(limit=30)
        self._render_history()
        for s in self.searches:
            if s["status"] == "done":
                self._load_search_entries(int(s["id"]))
                break
        self.downloads = self.backend.store.list_downloads(limit=100)
        self._prev_done_dl_count = sum(1 for d in self.downloads if d.get("status") == "done")
        self._render_downloads()

    def _tick_elapsed(self) -> None:
        if self._search_started_at is not None:
            elapsed = int(time.time() - self._search_started_at)
            self.status_lbl.setText(f"{self._search_stage_text}  ({elapsed}s)")

    def _on_update_available(self, data: dict) -> None:
        self._update_info = dict(data)
        tag = data.get("tag_name", "")
        self.update_btn.setText(f"↑ Update available: {tag}")
        self.update_btn.setVisible(True)

    def _handle_event(self, event: str, data: dict) -> None:
        if event == "vpn_status":
            self._render_vpn(data)
        elif event == "irc_status":
            self._render_irc(data)
        elif event == "search_state":
            self._render_search_state(data)
        elif event == "search_complete":
            self.downloaded_keys = self.backend.store.get_downloaded_keys()
            self.searches = self.backend.store.list_searches(limit=30)
            self._render_history()
            self._load_search_entries(int(data["search_id"]))
        elif event == "downloads_updated":
            self.downloads = data.get("downloads", [])
            self.cooldown_remaining = int(data.get("cooldown_remaining", 0))
            active_ids = {int(d["id"]) for d in self.downloads if d.get("status") == "downloading"}
            self.progress_map = {k: v for k, v in self.progress_map.items() if k in active_ids}
            self._render_downloads()
        elif event == "cooldown_tick":
            self.cooldown_remaining = int(data.get("cooldown_remaining", 0))
            reason = sanitize_irc_text(str(data.get("reason") or ""), max_len=120)
            if self.cooldown_remaining > 0:
                if reason:
                    self.cooldown_lbl.setText(f"Paused {self.cooldown_remaining}s — {reason}")
                else:
                    self.cooldown_lbl.setText(f"Next request in {self.cooldown_remaining}s…")
            else:
                self.cooldown_lbl.setText("")
        elif event == "channel_topic":
            self._on_channel_topic(data)
        elif event == "channel_notice":
            self._on_channel_notice(data)
        elif event == "channel_alert":
            self._on_channel_alert(data)
        elif event == "throttle_backoff":
            delay = int(data.get("delay_seconds", 0))
            reason = sanitize_irc_text(str(data.get("reason") or ""), max_len=140)
            if delay > 0:
                self.cooldown_lbl.setText(f"Rate-limit backoff ({delay}s): {reason}")
        elif event == "download_progress":
            did = int(data["id"])
            self.progress_map[did] = data
            self._update_download_progress_row(did, data)
        elif event == "update_available":
            self._on_update_available(data)
        elif event == "log":
            ts = datetime.fromtimestamp(data.get("ts", time.time())).strftime("%H:%M:%S")
            lvl = str(data.get("level") or "info").lower()
            lvl_tag = f"[{lvl.upper()}] " if lvl in ("warn", "error") else ""
            self.log_view.appendPlainText(f"[{ts}] {lvl_tag}{data.get('message', '')}")

    def _render_vpn(self, vpn: dict) -> None:
        mode = vpn.get("mode", "vpn")
        if vpn.get("connected") and mode == "any":
            self.vpn_pill.setText("● No VPN Lock · Direct")
            self.vpn_pill.setObjectName("statusPillWarn")
            self.vpn_banner.setVisible(False)
            if not self.backend.engine.search_state.get("active"):
                self.search_btn.setEnabled(True)
        elif vpn.get("connected"):
            self.vpn_pill.setText(f"● {vpn.get('adapter_name') or 'VPN'} · {vpn.get('ipv4')}")
            self.vpn_pill.setObjectName("statusPillOk")
            self.vpn_banner.setVisible(False)
            if not self.backend.engine.search_state.get("active"):
                self.search_btn.setEnabled(True)
        else:
            self.vpn_pill.setText("● Interface Disconnected")
            self.vpn_pill.setObjectName("statusPillErr")
            self.vpn_banner_lbl.setText(f"Outbound traffic locked: {vpn.get('error') or 'No active bound network interface.'}")
            self.vpn_banner.setVisible(True)
            self.search_btn.setEnabled(False)
        self.vpn_pill.style().unpolish(self.vpn_pill)
        self.vpn_pill.style().polish(self.vpn_pill)

    def _render_irc(self, irc: dict) -> None:
        st = irc.get("state", "disconnected")
        nick = irc.get("nick", "")
        suffix = f" ({nick})" if nick else ""
        if st == "connected":
            self.irc_pill.setText(f"● IRC Connected{suffix}")
            self.irc_pill.setObjectName("statusPillOk")
        elif st == "connecting":
            self.irc_pill.setText(f"● Connecting{suffix}…")
            self.irc_pill.setObjectName("statusPillWarn")
        elif st == "error":
            self.irc_pill.setText(f"● IRC Error{suffix}")
            self.irc_pill.setObjectName("statusPillErr")
        else:
            self.irc_pill.setText(f"● IRC Idle{suffix}")
            self.irc_pill.setObjectName("statusPill")
            self.topic_banner.setVisible(False)
        self.irc_pill.style().unpolish(self.irc_pill)
        self.irc_pill.style().polish(self.irc_pill)

    def _style_etiquette_banners(self) -> None:
        is_light = self.theme == THEME_LIGHT
        sev = str((self._active_alert or {}).get("severity") or "warn")
        if sev == "error":
            self.alert_banner.setObjectName("alertBannerErr")
            self.alert_banner_lbl.setStyleSheet(
                "color: #991b1b; font-weight: 600;" if is_light else "color: #fecaca; font-weight: 600;"
            )
        else:
            self.alert_banner.setObjectName("alertBanner")
            self.alert_banner_lbl.setStyleSheet(
                "color: #92400e; font-weight: 600;" if is_light else "color: #fde68a; font-weight: 600;"
            )
        self.alert_banner.style().unpolish(self.alert_banner)
        self.alert_banner.style().polish(self.alert_banner)
        self.topic_lbl.setStyleSheet(
            "color: #163b42; font-size: 9pt;" if is_light else "color: #e8dde1; font-size: 9pt;"
        )

    def _on_channel_topic(self, data: dict) -> None:
        chan = sanitize_irc_text(str(data.get("channel") or ""), max_len=64)
        topic = sanitize_irc_text(str(data.get("topic") or ""), max_len=600)
        set_by = sanitize_irc_text(str(data.get("set_by") or ""), max_len=64)
        set_at = int(data.get("set_at") or 0)
        prev = self._current_topic_info or {}
        changed = (
            str(prev.get("channel") or "").lower() != chan.lower()
            or str(prev.get("topic") or "") != topic
            or bool(data.get("is_update"))
        )
        self._current_topic_info = {
            "channel": chan,
            "topic": topic,
            "set_by": set_by,
            "set_at": set_at,
        }
        if changed:
            self._dismissed_topic_key = None
        self._refresh_topic_banner_visibility()

    def _refresh_topic_banner_visibility(self) -> None:
        cfg = self.backend.get_config()
        show_setting = bool(cfg.get("show_topic_banner", True))
        info = self._current_topic_info
        if not show_setting or not info or not info.get("topic"):
            self.topic_banner.setVisible(False)
            return
        key = (str(info["channel"]).lower(), str(info["topic"]))
        if self._dismissed_topic_key == key:
            self.topic_banner.setVisible(False)
            return
        prefix = f"{info['channel']} Topic: " if info.get("channel") else "Topic: "
        full_text = prefix + str(info["topic"])
        if self._topic_expanded:
            self.topic_lbl.setText(full_text)
        else:
            avail_w = max(240, self.topic_lbl.width() or (self.width() - 260))
            elided = self.topic_lbl.fontMetrics().elidedText(full_text, Qt.ElideRight, avail_w)
            self.topic_lbl.setText(elided)
        meta = ""
        if info.get("set_by"):
            meta = f"\n\nSet by {info['set_by']}"
            if info.get("set_at"):
                try:
                    dt = datetime.fromtimestamp(int(info["set_at"])).strftime("%Y-%m-%d %H:%M")
                    meta += f" on {dt}"
                except Exception:
                    pass
        self.topic_lbl.setToolTip(f"{prefix}{info['topic']}{meta}")
        self.topic_lbl.setWordWrap(self._topic_expanded)
        self.topic_expand_btn.setText("Collapse" if self._topic_expanded else "Expand")
        self._style_etiquette_banners()
        self.topic_banner.setVisible(True)

    def _toggle_topic_expand(self) -> None:
        self._topic_expanded = not self._topic_expanded
        self._refresh_topic_banner_visibility()

    def _dismiss_topic_banner(self) -> None:
        if self._current_topic_info:
            self._dismissed_topic_key = (
                str(self._current_topic_info.get("channel") or "").lower(),
                str(self._current_topic_info.get("topic") or ""),
            )
        self.topic_banner.setVisible(False)

    def _on_channel_alert(self, data: dict) -> None:
        msg = sanitize_irc_text(str(data.get("message") or data.get("reason") or ""), max_len=400)
        if not msg:
            return
        self._active_alert = dict(data)
        self.alert_banner_lbl.setText(msg)
        self._style_etiquette_banners()
        self.alert_banner.setVisible(True)

    def _acknowledge_channel_alert(self) -> None:
        alert = self._active_alert or {}
        chan = str(alert.get("channel") or "").strip()
        kind = str(alert.get("kind") or "")
        self._active_alert = None
        self.alert_banner.setVisible(False)
        if chan and kind in ("kick", "banned", "invite_only", "registered_only", "channel_full", "bad_key", "no_such_channel", "too_many_channels"):
            self.backend.clear_channel_block(chan)

    def _notice_matches_filter(self, item: dict, flt: str) -> bool:
        cat = item["category"]
        sev = item["severity"]
        if flt == "topic":
            return cat in ("topic", "notice")
        if flt == "ops":
            return cat in ("op", "service")
        if flt == "alert":
            return cat == "alert" or sev in ("warn", "error")
        if flt == "motd":
            return cat == "motd"
        if flt == "bot":
            return cat == "bot"
        return True

    def _format_notice_line(self, item: dict) -> str:
        cat_tags = {
            "topic": "TOPIC",
            "motd": "MOTD",
            "op": "OP",
            "service": "SERVICE",
            "notice": "NOTICE",
            "bot": "BOT",
            "alert": "ALERT",
        }
        ts = datetime.fromtimestamp(item["ts"]).strftime("%H:%M:%S")
        tag = cat_tags.get(item["category"], item["category"].upper())
        chan_part = f" {item['channel']}" if item["channel"] else ""
        sender = item["sender"] or "server"
        text = item["text"]
        if "\n" in text:
            indented = "\n    ".join(text.splitlines())
            return f"[{ts}] [{tag}{chan_part}] <{sender}>\n    {indented}"
        return f"[{ts}] [{tag}{chan_part}] <{sender}> {text}"

    def _on_channel_notice(self, data: dict) -> None:
        entry = {
            "category": str(data.get("category") or "notice"),
            "sender": sanitize_irc_text(str(data.get("sender") or "server"), max_len=64),
            "channel": sanitize_irc_text(str(data.get("channel") or ""), max_len=64),
            "text": str(data.get("text") or ""),
            "ts": float(data.get("ts") or time.time()),
            "severity": str(data.get("severity") or "info"),
            "unread": bool(data.get("unread", True)),
        }
        if not entry["text"].strip():
            return
        self.channel_notices.append(entry)
        if len(self.channel_notices) > 400:
            self.channel_notices = self.channel_notices[-400:]
        if entry["unread"] and self.tabs.currentIndex() != self._notices_tab_index:
            self.unread_notices += 1
        self._update_notices_badge()
        flt = str(self.notices_filter_combo.currentData() or "all")
        if self._notice_matches_filter(entry, flt):
            self.notices_view.appendPlainText(self._format_notice_line(entry))

    def _update_notices_badge(self) -> None:
        show_badge = bool(self.backend.get_config().get("show_notices_badge", True))
        if self.unread_notices > 0 and show_badge:
            self.tabs.setTabText(self._notices_tab_index, f"Notices ({self.unread_notices})")
            self.notices_pill.setText(f"● Notices ({self.unread_notices})")
            self.notices_pill.setVisible(True)
        else:
            self.tabs.setTabText(self._notices_tab_index, "Notices")
            self.notices_pill.setVisible(False)

    def _open_notices_tab(self) -> None:
        self.tabs.setCurrentIndex(self._notices_tab_index)
        self._mark_notices_read()

    def _on_tab_changed(self, index: int) -> None:
        if index == self._notices_tab_index:
            self._mark_notices_read()

    def _mark_notices_read(self) -> None:
        self.unread_notices = 0
        for item in self.channel_notices:
            item["unread"] = False
        self._update_notices_badge()

    def _clear_notices(self) -> None:
        self.channel_notices.clear()
        self.unread_notices = 0
        self._update_notices_badge()
        self.notices_view.clear()

    def _render_notices(self) -> None:
        flt = str(self.notices_filter_combo.currentData() or "all")
        lines = [
            self._format_notice_line(item)
            for item in self.channel_notices
            if self._notice_matches_filter(item, flt)
        ]
        self.notices_view.setPlainText("\n".join(lines))
        sb = self.notices_view.verticalScrollBar()
        if sb is not None:
            sb.setValue(sb.maximum())

    def _render_search_state(self, st: dict) -> None:
        stage = st.get("stage", "idle")
        active = bool(st.get("active"))
        err = st.get("error")
        notice = st.get("notice")

        if active:
            self.search_btn.setText("Searching…")
            self.search_btn.setEnabled(False)
            self.channel_combo.setEnabled(False)
            self.cancel_search_btn.setVisible(True)
            if self._search_started_at is None:
                self._search_started_at = st.get("started_at") or time.time()
        else:
            self._search_started_at = None
            self.cancel_search_btn.setVisible(False)
            self.channel_combo.setEnabled(True)
            self.search_btn.setText("Search")
            self.search_btn.setEnabled(self.backend.vpn_status.connected)

        if stage == "done":
            self._search_stage_text = f"Found {st.get('result_count', 0)} result(s) for \"{st.get('query', '')}\"."
        elif err:
            self._search_stage_text = "Search failed."
        else:
            self._search_stage_text = STAGE_LABELS.get(stage, stage)
        self.status_lbl.setText(self._search_stage_text)

        if err:
            self.notice_lbl.setObjectName("noticeErr")
            self.notice_lbl.setText(err)
        elif notice:
            self.notice_lbl.setObjectName("noticeOk")
            self.notice_lbl.setText(notice)
        else:
            self.notice_lbl.setText("")
        self.notice_lbl.style().unpolish(self.notice_lbl)
        self.notice_lbl.style().polish(self.notice_lbl)

        alt_preset = self._find_alternate_channel_preset()
        show_alt = (
            not active
            and alt_preset is not None
            and bool(st.get("query"))
            and (bool(err) or (stage == "done" and int(st.get("result_count", 0)) == 0))
        )
        if show_alt and alt_preset is not None:
            self.try_other_chan_btn.setText(f"→ Try on {alt_preset.get('name') or alt_preset.get('channel')}")
            self.try_other_chan_btn.setVisible(True)
        else:
            self.try_other_chan_btn.setVisible(False)

    def _find_alternate_channel_preset(self) -> Optional[dict]:
        cfg = self.backend.get_config()
        cur_srv = str(cfg.get("server", "")).lower()
        cur_chan = str(cfg.get("channel", "")).lower()
        for p in cfg.get("saved_channels") or []:
            if not isinstance(p, dict):
                continue
            if str(p.get("server", "")).lower() != cur_srv or str(p.get("channel", "")).lower() != cur_chan:
                return p
        return None

    def _on_try_other_channel(self) -> None:
        alt = self._find_alternate_channel_preset()
        if not alt:
            return
        alt_srv = str(alt.get("server", "")).lower()
        alt_chan = str(alt.get("channel", "")).lower()
        for i in range(self.channel_combo.count()):
            data = self.channel_combo.itemData(i)
            if isinstance(data, dict) and str(data.get("server", "")).lower() == alt_srv and str(data.get("channel", "")).lower() == alt_chan:
                self.channel_combo.blockSignals(True)
                self.channel_combo.setCurrentIndex(i)
                self.channel_combo.blockSignals(False)
                self.backend.update_config(
                    {
                        "server": data.get("server"),
                        "port": int(data.get("port", 6697)),
                        "channel": data.get("channel"),
                        "search_prefix": data.get("search_prefix", "@search"),
                        "use_tls": bool(data.get("use_tls", True)),
                        "verify_tls_cert": bool(data.get("verify_tls_cert", False)),
                    },
                    recheck_vpn=False,
                )
                break
        if not self.search_input.text().strip():
            last_q = str(self.backend.engine.search_state.get("query") or "").strip()
            if last_q:
                self.search_input.setText(last_q)
        self._on_search()

    def _render_channels(self) -> None:
        cfg = self.backend.get_config()
        presets = cfg.get("saved_channels") or []
        cur_srv = str(cfg.get("server", "")).lower()
        cur_chan = str(cfg.get("channel", "")).lower()
        self.channel_combo.blockSignals(True)
        self.channel_combo.clear()
        selected_idx = 0
        for idx, p in enumerate(presets):
            name = p.get("name") or f"{p.get('server')} {p.get('channel')}"
            self.channel_combo.addItem(name, p)
            if str(p.get("server", "")).lower() == cur_srv and str(p.get("channel", "")).lower() == cur_chan:
                selected_idx = idx
        if presets:
            self.channel_combo.setCurrentIndex(selected_idx)
        self.channel_combo.blockSignals(False)

    def _on_channel_combo_changed(self, index: int) -> None:
        preset = self.channel_combo.itemData(index)
        if not isinstance(preset, dict):
            return
        cfg = self.backend.get_config()
        prev_target = (
            str(cfg.get("server", "")).lower(),
            int(cfg.get("port", 6697)),
            bool(cfg.get("use_tls", True)),
            bool(cfg.get("verify_tls_cert", False)),
        )
        new_port = int(preset.get("port", 6697))
        new_tls = bool(preset.get("use_tls", True))
        new_verify = bool(preset.get("verify_tls_cert", False))
        new_target = (
            str(preset.get("server", "")).lower(),
            new_port,
            new_tls,
            new_verify,
        )
        self.backend.update_config(
            {
                "server": preset.get("server"),
                "port": new_port,
                "channel": preset.get("channel"),
                "search_prefix": preset.get("search_prefix", "@search"),
                "use_tls": new_tls,
                "verify_tls_cert": new_verify,
            },
            recheck_vpn=False,
        )
        if prev_target != new_target:
            self.backend.disconnect_irc()

    def _open_channels_dialog(self) -> None:
        def _after(saved_preset: Optional[dict]) -> None:
            cfg = self.backend.get_config()
            presets = cfg.get("saved_channels") or []
            target_preset = saved_preset
            if target_preset is None and presets:
                cur_srv = str(cfg.get("server", "")).lower()
                cur_chan = str(cfg.get("channel", "")).lower()
                still_exists = any(
                    isinstance(p, dict)
                    and str(p.get("server", "")).lower() == cur_srv
                    and str(p.get("channel", "")).lower() == cur_chan
                    for p in presets
                )
                if not still_exists and isinstance(presets[0], dict):
                    target_preset = presets[0]
            if target_preset:
                prev_target = (
                    str(cfg.get("server", "")).lower(),
                    int(cfg.get("port", 6697)),
                    bool(cfg.get("use_tls", True)),
                    bool(cfg.get("verify_tls_cert", False)),
                )
                new_target = (
                    str(target_preset.get("server", "")).lower(),
                    int(target_preset.get("port", 6697)),
                    bool(target_preset.get("use_tls", True)),
                    bool(target_preset.get("verify_tls_cert", False)),
                )
                self.backend.update_config(
                    {
                        "server": target_preset.get("server"),
                        "port": int(target_preset.get("port", 6697)),
                        "channel": target_preset.get("channel"),
                        "search_prefix": target_preset.get("search_prefix", "@search"),
                        "use_tls": bool(target_preset.get("use_tls", True)),
                        "verify_tls_cert": bool(target_preset.get("verify_tls_cert", False)),
                    },
                    recheck_vpn=False,
                )
                if prev_target != new_target:
                    self.backend.disconnect_irc()
            self._render_channels()

        ChannelsDialog(self, self.backend, _after).exec()

    def _render_history(self) -> None:
        self.history_combo.blockSignals(True)
        self.history_combo.clear()
        selected_idx = -1
        for idx, s in enumerate(self.searches):
            chan = str(s.get("channel") or "").strip()
            meta = f"{s['result_count']} · {chan}" if chan else str(s["result_count"])
            self.history_combo.addItem(f"{s['query']}  ({meta})", int(s["id"]))
            if self.active_search_id is not None and int(s["id"]) == self.active_search_id:
                selected_idx = idx
        if selected_idx >= 0:
            self.history_combo.setCurrentIndex(selected_idx)
        self.history_combo.blockSignals(False)

    def _on_history_combo_changed(self, index: int) -> None:
        sid = self.history_combo.itemData(index)
        if sid is not None:
            self._load_search_entries(int(sid))

    def _delete_current_search(self) -> None:
        sid = self.active_search_id
        if sid is None:
            data = self.history_combo.currentData()
            sid = int(data) if data is not None else None
        if sid is None:
            return
        self.backend.store.delete_search(sid)
        self.downloaded_keys = self.backend.store.get_downloaded_keys()
        self.searches = self.backend.store.list_searches(limit=30)
        self.active_search_id = None
        self.raw_entries = []
        self.deduped_entries = []
        self.entries_by_trigger.clear()
        self.deduped_by_trigger.clear()
        self.visible_by_trigger.clear()
        self.selected_triggers.clear()
        if self.searches:
            for s in self.searches:
                if s["status"] == "done":
                    self._load_search_entries(int(s["id"]))
                    return
            self._load_search_entries(int(self.searches[0]["id"]))
            return
        self._render_history()
        self._render_catalog()

    def _rededupe_and_render(self) -> None:
        dep_bots = set(self.backend.get_config().get("deprioritized_bots") or [])
        self.deduped_entries = deduplicate_entries(self.raw_entries, deprioritized_bots=dep_bots)
        self.deduped_by_trigger = {e["raw_trigger"]: e for e in self.deduped_entries}
        self._render_catalog()

    def _load_search_entries(self, search_id: int) -> None:
        self.active_search_id = search_id
        loaded = self.backend.store.get_search_entries(search_id)
        self.raw_entries = [reparse_entry(e) for e in loaded]
        dep_bots = set(self.backend.get_config().get("deprioritized_bots") or [])
        self.deduped_entries = deduplicate_entries(self.raw_entries, deprioritized_bots=dep_bots)
        self.entries_by_trigger = {e["raw_trigger"]: e for e in self.raw_entries}
        self.deduped_by_trigger = {e["raw_trigger"]: e for e in self.deduped_entries}
        self.selected_triggers.clear()

        cur_bot = self.bot_combo.currentText()
        bots = sorted({str(e.get("bot", "")) for e in self.raw_entries if e.get("bot")}, key=str.lower)
        self.bot_combo.blockSignals(True)
        self.bot_combo.clear()
        self.bot_combo.addItem("All Bots")
        for b in bots:
            self.bot_combo.addItem(b)
        if cur_bot in bots:
            self.bot_combo.setCurrentText(cur_bot)
        self.bot_combo.blockSignals(False)

        self._render_history()
        self._render_catalog()

    def _on_bot_or_dedupe_changed(self, _val=None) -> None:
        visible = self._get_visible_entries()
        vis_trigs = {e["raw_trigger"] for e in visible}
        self.selected_triggers &= vis_trigs
        self._render_catalog(rows=visible)

    def _on_format_combo_changed(self, index: int) -> None:
        key = self.format_combo.itemData(index)
        self.format_filter = str(key or "ALL")
        self.backend.update_config({"default_format_filter": self.format_filter}, recheck_vpn=False)
        self._render_catalog()

    def _get_visible_entries(self) -> List[dict]:
        source = self.deduped_entries if self.dedupe_cb.isChecked() else self.raw_entries
        tokens = [t for t in self.filter_input.text().strip().lower().split() if t]
        fmt_filter = self.format_filter
        bot_filter = self.bot_combo.currentText()
        out = []
        for e in source:
            fmt = (e.get("format") or "OTHER").upper()
            if fmt_filter != "ALL":
                if fmt_filter == "EPUB":
                    if not fmt.startswith("EPUB"):
                        continue
                elif fmt_filter == "EPUB (DIRECT)":
                    if fmt != "EPUB":
                        continue
                elif fmt_filter == "OTHER":
                    if fmt.startswith(("EPUB", "PDF", "MOBI", "AZW", "AUDIO")):
                        continue
                elif fmt_filter == "AUDIO":
                    if fmt != "AUDIO":
                        continue
                elif not fmt.startswith(fmt_filter):
                    continue
            if bot_filter and bot_filter != "All Bots":
                alts = e.get("alt_entries") or []
                row_bots = {str(e.get("bot", ""))} | {str(a.get("bot", "")) for a in alts}
                if bot_filter not in row_bots:
                    continue
                if self.dedupe_cb.isChecked() and str(e.get("bot", "")) != bot_filter:
                    all_copies = [e] + list(alts)
                    match_idx = next(
                        (i for i, c in enumerate(all_copies) if str(c.get("bot", "")) == bot_filter),
                        None,
                    )
                    if match_idx is not None:
                        promoted = dict(all_copies[match_idx])
                        rest = [c for i, c in enumerate(all_copies) if i != match_idx]
                        promoted["alt_entries"] = rest
                        promoted["bot_count"] = len(all_copies)
                        e = promoted
            if tokens:
                hay = f"{e.get('title','')} {e.get('author','')} {e.get('filename','')} {e.get('bot','')} {fmt}".lower()
                if not all(tok in hay for tok in tokens):
                    continue
            out.append(e)
        return apply_stacked_sort(out, self.sort_stack)

    def _update_sort_headings(self) -> None:
        rank_map = {col: (idx + 1, direction) for idx, (col, direction) in enumerate(self.sort_stack)}
        multi = len(self.sort_stack) > 1
        for col_idx, col_key in self._heading_map.items():
            base = self._heading_labels[col_idx]
            if col_key in rank_map:
                rank, direction = rank_map[col_key]
                arrow = "▲" if direction == "asc" else "▼"
                text = f"{base} {rank}{arrow}" if multi else f"{base} {arrow}"
            else:
                text = base
            self.catalog_table.setHorizontalHeaderItem(col_idx, QTableWidgetItem(text))

    def _on_header_clicked(self, logical_index: int) -> None:
        col = self._heading_map.get(logical_index)
        if not col:
            return
        shift = bool(QApplication.keyboardModifiers() & Qt.ShiftModifier)
        if shift:
            for idx, (c, d) in enumerate(self.sort_stack):
                if c == col:
                    self.sort_stack[idx] = (c, "desc" if d == "asc" else "asc")
                    break
            else:
                self.sort_stack.append((col, "asc"))
                if len(self.sort_stack) > 3:
                    self.sort_stack = self.sort_stack[:3]
        else:
            if self.sort_stack and self.sort_stack[0][0] == col:
                c, d = self.sort_stack[0]
                self.sort_stack[0] = (c, "desc" if d == "asc" else "asc")
            else:
                rest = [(c, d) for c, d in self.sort_stack if c != col]
                self.sort_stack = [(col, "asc")] + rest[:2]
        self._update_sort_headings()
        self._render_catalog()

    def _render_catalog(self, rows: Optional[List[dict]] = None) -> None:
        rows = self._get_visible_entries() if rows is None else rows
        self.visible_entries = rows
        self.visible_by_trigger = {e["raw_trigger"]: e for e in rows}
        self.count_badge.setText(f"{len(rows)} book{'' if len(rows) == 1 else 's'}")
        show_dl_badge = bool(self.backend.get_config().get("track_download_history", True))

        is_light = self.theme == THEME_LIGHT
        c_title = QColor("#0f2429" if is_light else "#f3f0f2")
        c_muted = QColor("#365c63" if is_light else "#ccb0ba")
        c_chk_on = QColor("#0d9488" if is_light else "#f43f5e")
        c_chk_off = QColor("#77989b" if is_light else "#876974")
        c_epub = QColor("#0f766e" if is_light else "#6ee7b7")
        c_epub_alt = QColor("#0d9488" if is_light else "#86efac")
        c_pdf = QColor("#b45309" if is_light else "#fbbf24")
        c_audio = QColor("#6d28d9" if is_light else "#c4b5fd")
        c_other = QColor("#365c63" if is_light else "#ccb0ba")
        c_size = QColor("#406970" if is_light else "#b89aa5")

        self.catalog_table.setUpdatesEnabled(False)
        self.catalog_table.setRowCount(len(rows))
        for r, e in enumerate(rows):
            self.catalog_table.setRowHeight(r, 30)
            trig = e["raw_trigger"]
            checked = trig in self.selected_triggers

            chk = QTableWidgetItem("☑" if checked else "☐")
            chk.setTextAlignment(Qt.AlignCenter)
            chk.setForeground(c_chk_on if checked else c_chk_off)
            self.catalog_table.setItem(r, 0, chk)

            raw_title = str(e.get("title", ""))
            is_downloaded = show_dl_badge and (e.get("dedupe_key") in self.downloaded_keys)
            t_item = QTableWidgetItem(f"✓ {raw_title}" if is_downloaded else raw_title)
            if is_downloaded:
                t_item.setToolTip("Previously downloaded")
            t_item.setForeground(c_title)
            self.catalog_table.setItem(r, 1, t_item)

            a_item = QTableWidgetItem(str(e.get("author", "")))
            a_item.setForeground(c_muted)
            self.catalog_table.setItem(r, 2, a_item)

            fmt = str(e.get("format", "OTHER"))
            f_item = QTableWidgetItem(fmt)
            f_item.setTextAlignment(Qt.AlignCenter)
            if fmt.startswith("EPUB"):
                f_item.setForeground(c_epub if fmt == "EPUB" else c_epub_alt)
            elif fmt.startswith("PDF"):
                f_item.setForeground(c_pdf)
            elif fmt == "AUDIO":
                f_item.setForeground(c_audio)
            else:
                f_item.setForeground(c_other)
            self.catalog_table.setItem(r, 3, f_item)

            s_item = QTableWidgetItem(str(e.get("size_text") or "—"))
            s_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            s_item.setForeground(c_size)
            self.catalog_table.setItem(r, 4, s_item)

            alts = e.get("alt_entries") or []
            bot_disp = f"{e.get('bot', '')} (+{len(alts)})" if alts else str(e.get("bot", ""))
            b_item = QTableWidgetItem(bot_disp)
            b_item.setForeground(c_muted)
            self.catalog_table.setItem(r, 5, b_item)
        self.catalog_table.setUpdatesEnabled(True)
        self._update_download_btn()

    def _toggle_row(self, row: int) -> None:
        if row < 0 or row >= len(self.visible_entries):
            return
        trig = self.visible_entries[row]["raw_trigger"]
        if trig in self.selected_triggers:
            self.selected_triggers.remove(trig)
            checked = False
        else:
            self.selected_triggers.add(trig)
            checked = True
        chk = self.catalog_table.item(row, 0)
        if chk is not None:
            is_light = self.theme == THEME_LIGHT
            chk.setText("☑" if checked else "☐")
            on_col = "#0d9488" if is_light else "#f43f5e"
            off_col = "#77989b" if is_light else "#876974"
            chk.setForeground(QColor(on_col if checked else off_col))
        self._update_download_btn()

    def _on_catalog_cell_clicked(self, row: int, _col: int) -> None:
        self._toggle_row(row)

    def _toggle_current_row(self) -> None:
        self._toggle_row(self.catalog_table.currentRow())

    def _on_catalog_current_changed(self, row: int, _col: int, _prev_r: int, _prev_c: int) -> None:
        if 0 <= row < len(self.visible_entries):
            self.trigger_bar.setText(f"Trigger: {self.visible_entries[row].get('raw_trigger', '')}")

    def _on_catalog_context_menu(self, pos) -> None:
        row = self.catalog_table.rowAt(pos.y())
        if row < 0 or row >= len(self.visible_entries):
            return
        self.catalog_table.selectRow(row)
        e = self.visible_entries[row]
        menu = QMenu(self)
        act_dl = menu.addAction("Download Now")
        act_toggle = menu.addAction("Toggle Select")
        alts = e.get("alt_entries") or []
        act_alts = menu.addAction(f"Show Alternate Copies ({len(alts) + 1})…") if alts else None
        menu.addSeparator()
        act_copy = menu.addAction("Copy Raw Trigger")
        bot_name = str(e.get("bot", "")).strip()
        dep_list = [str(b) for b in (self.backend.get_config().get("deprioritized_bots") or [])]
        is_dep = any(b.lower() == bot_name.lower() for b in dep_list)
        act_dep = (
            menu.addAction(f"Restore Bot '{bot_name}'" if is_dep else f"Deprioritize Bot '{bot_name}'")
            if bot_name
            else None
        )

        chosen = menu.exec(self.catalog_table.viewport().mapToGlobal(pos))
        if chosen is act_dl:
            self._enqueue_single(e)
        elif chosen is act_toggle:
            self._toggle_row(row)
        elif act_alts is not None and chosen is act_alts:
            AltBotsDialog(self, e, self._enqueue_single).exec()
        elif chosen is act_copy:
            QApplication.clipboard().setText(str(e.get("raw_trigger", "")))
        elif act_dep is not None and chosen is act_dep:
            if is_dep:
                new_dep = [b for b in dep_list if b.lower() != bot_name.lower()]
            else:
                new_dep = dep_list + [bot_name]
            self.backend.update_config({"deprioritized_bots": new_dep}, recheck_vpn=False)
            self._rededupe_and_render()

    def _select_all_visible(self) -> None:
        for e in self.visible_entries:
            self.selected_triggers.add(e["raw_trigger"])
        self._render_catalog()

    def _clear_selection(self) -> None:
        self.selected_triggers.clear()
        self._render_catalog()

    def _update_download_btn(self) -> None:
        n = len(self.selected_triggers)
        self.download_btn.setText(f"Download Selected ({n})")
        self.download_btn.setEnabled(n > 0)

    def _on_search(self) -> None:
        query = self.search_input.text().strip()
        if not query:
            return
        vpn = self.backend.recheck_vpn()
        if not vpn["connected"]:
            QMessageBox.warning(self, "Network Interface Locked", vpn["error"])
            return
        if self.backend.engine.search_state.get("active"):
            return
        self.backend.start_search(query)

    def _enqueue_single(self, e: dict) -> None:
        vpn = self.backend.recheck_vpn()
        if not vpn["connected"]:
            QMessageBox.warning(self, "Network Interface Locked", vpn["error"])
            return
        self.backend.enqueue_downloads(
            [
                {
                    "entry_id": e.get("id"),
                    "raw_trigger": e["raw_trigger"],
                    "bot": e["bot"],
                    "channel": e["channel"],
                    "title": e["title"],
                    "author": e["author"],
                    "format": e["format"],
                    "filename": e["filename"],
                    "size_bytes": e.get("size_bytes", 0),
                    "alt_entries": list(e.get("alt_entries") or []),
                }
            ]
        )

    def _enqueue_selected(self) -> None:
        vpn = self.backend.recheck_vpn()
        if not vpn["connected"]:
            QMessageBox.warning(self, "Network Interface Locked", vpn["error"])
            return
        items = []
        for trig in list(self.selected_triggers):
            e = (
                self.visible_by_trigger.get(trig)
                or (self.deduped_by_trigger.get(trig) if self.dedupe_cb.isChecked() else None)
                or self.entries_by_trigger.get(trig)
            )
            if e:
                items.append(
                    {
                        "entry_id": e.get("id"),
                        "raw_trigger": e["raw_trigger"],
                        "bot": e["bot"],
                        "channel": e["channel"],
                        "title": e["title"],
                        "author": e["author"],
                        "format": e["format"],
                        "filename": e["filename"],
                        "size_bytes": e.get("size_bytes", 0),
                        "alt_entries": list(e.get("alt_entries") or []),
                    }
                )
        if not items:
            return
        self.backend.enqueue_downloads(items)
        self.selected_triggers.clear()
        self._render_catalog()

    def _update_download_progress_row(self, download_id: int, data: dict) -> None:
        cur = int(data.get("progress_bytes", 0) or 0)
        tot = int(data.get("total_bytes", 0) or 0)
        pct = min(100, int((cur / tot) * 100)) if tot > 0 else 0
        speed = f" · {_fmt_bytes(data['speed_bps'])}/s" if data.get("speed_bps") else ""
        prog_txt = f"{pct}% · {_fmt_bytes(cur)}/{_fmt_bytes(tot)}{speed}" if tot else "—"
        self.active_bar.setValue(pct)
        for r, d in enumerate(self.downloads):
            if int(d["id"]) == download_id and r < self.dl_table.rowCount():
                pr_item = self.dl_table.item(r, 3)
                if pr_item is not None:
                    pr_item.setText(prog_txt)
                break

    def _render_downloads(self) -> None:
        active_count = sum(1 for d in self.downloads if d.get("status") in ("queued", "requesting", "waiting_bot", "downloading"))
        done_count = sum(1 for d in self.downloads if d.get("status") == "done")
        if done_count != self._prev_done_dl_count or (self._prev_active_dl_count > 0 and active_count == 0):
            self.downloaded_keys = self.backend.store.get_downloaded_keys()
            self._render_catalog()
        if self._prev_active_dl_count > 0 and active_count == 0:
            if bool(self.backend.get_config().get("notify_queue_complete", True)) and not self.isActiveWindow():
                QApplication.alert(self, 0)
        self._prev_done_dl_count = done_count
        self._prev_active_dl_count = active_count
        self.tabs.setTabText(0, f"Download Queue ({active_count})" if active_count else "Download Queue")
        self.cooldown_lbl.setText(f"Next request in {self.cooldown_remaining}s…" if self.cooldown_remaining > 0 else "")

        self.dl_table.setUpdatesEnabled(False)
        self.dl_table.setRowCount(len(self.downloads))
        active_pct = 0
        is_light = self.theme == THEME_LIGHT
        for r, d in enumerate(self.downloads):
            self.dl_table.setRowHeight(r, 32)
            did = int(d["id"])
            status = str(d.get("status", ""))
            p = self.progress_map.get(did, {}) if status == "downloading" else {}
            cur = int(p.get("progress_bytes", d.get("progress_bytes", 0)) or 0)
            tot = int(p.get("total_bytes", d.get("total_bytes", 0)) or 0)
            pct = 100 if status == "done" else (min(100, int((cur / tot) * 100)) if tot > 0 else 0)
            if status == "downloading":
                active_pct = pct
            speed = f" · {_fmt_bytes(p['speed_bps'])}/s" if status == "downloading" and p.get("speed_bps") else ""
            prog_txt = f"{pct}% · {_fmt_bytes(cur)}/{_fmt_bytes(tot)}{speed}" if tot else ("100%" if status == "done" else "—")
            detail = d.get("error") or d.get("output_path") or d.get("notice") or ""

            self.dl_table.setItem(r, 0, QTableWidgetItem(str(d.get("title", ""))))
            self.dl_table.setItem(r, 1, QTableWidgetItem(str(d.get("bot", ""))))
            st_item = QTableWidgetItem(status.replace("_", " ").title())
            st_item.setTextAlignment(Qt.AlignCenter)
            if status == "done":
                st_item.setForeground(QColor("#15803d" if is_light else "#6ee7b7"))
            elif status == "failed":
                st_item.setForeground(QColor("#b91c1c" if is_light else "#fda4af"))
            elif status in ("downloading", "waiting_bot", "requesting"):
                st_item.setForeground(QColor("#0d9488" if is_light else "#f43f5e"))
            self.dl_table.setItem(r, 2, st_item)

            pr_item = QTableWidgetItem(prog_txt)
            pr_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.dl_table.setItem(r, 3, pr_item)
            self.dl_table.setItem(r, 4, QTableWidgetItem(str(detail)))
        self.dl_table.setUpdatesEnabled(True)
        self.active_bar.setValue(active_pct)

    def _cancel_selected_download(self) -> None:
        row = self.dl_table.currentRow()
        if 0 <= row < len(self.downloads):
            self.backend.cancel_download(int(self.downloads[row]["id"]))

    def _retry_selected_download(self) -> None:
        row = self.dl_table.currentRow()
        if 0 <= row < len(self.downloads):
            d = self.downloads[row]
            if d.get("status") in ("failed", "cancelled"):
                vpn = self.backend.recheck_vpn()
                if not vpn["connected"]:
                    QMessageBox.warning(self, "Network Interface Locked", vpn["error"])
                    return
                retry_item = dict(d)
                retry_item["size_bytes"] = int(d.get("total_bytes") or 0)
                if not retry_item.get("alt_entries_json"):
                    match = self.deduped_by_trigger.get(str(d.get("raw_trigger", "")))
                    if match and match.get("alt_entries"):
                        retry_item["alt_entries"] = list(match["alt_entries"])
                self.backend.enqueue_downloads([retry_item])

    def _on_download_context_menu(self, pos) -> None:
        row = self.dl_table.rowAt(pos.y())
        if row < 0 or row >= len(self.downloads):
            return
        self.dl_table.selectRow(row)
        d = self.downloads[row]
        status = str(d.get("status", ""))
        out_raw = d.get("output_path")
        out_path = Path(str(out_raw)) if out_raw else None
        file_exists = bool(out_path and out_path.exists())
        parent_exists = bool(out_path and out_path.parent.exists())

        menu = QMenu(self)
        act_open_file = menu.addAction("Open File")
        act_open_file.setEnabled(status == "done" and file_exists)
        act_open_dir = menu.addAction("Open Containing Folder")
        act_open_dir.setEnabled(parent_exists)
        menu.addSeparator()
        act_retry = menu.addAction("Retry")
        act_retry.setEnabled(status in ("failed", "cancelled"))
        act_cancel = menu.addAction("Cancel")
        act_cancel.setEnabled(status in ("queued", "requesting", "waiting_bot", "downloading"))

        chosen = menu.exec(self.dl_table.viewport().mapToGlobal(pos))
        if chosen is act_open_file and out_path is not None:
            _safe_open_path(self, out_path, ensure_dir=False)
        elif chosen is act_open_dir and out_path is not None:
            _safe_open_path(self, out_path.parent, ensure_dir=False)
        elif chosen is act_retry:
            self._retry_selected_download()
        elif chosen is act_cancel:
            self.backend.cancel_download(int(d["id"]))

    def _on_download_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self.downloads):
            out = self.downloads[row].get("output_path")
            if out and Path(str(out)).parent.exists():
                _safe_open_path(self, Path(str(out)).parent, ensure_dir=False)

    def _open_folder(self) -> None:
        raw_dir = str(self.backend.get_config().get("download_dir") or "").strip() or str(Path.home() / "Downloads" / "Books")
        _safe_open_path(self, Path(raw_dir), ensure_dir=True)

    def _open_settings(self) -> None:
        if SettingsDialog(self, self.backend).exec() == QDialog.Accepted:
            self._render_channels()
            self._render_catalog()
            self._refresh_topic_banner_visibility()
            self._update_notices_badge()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._elapsed_timer.stop()
        if not self._smoke_test and not self.isMaximized() and not self.isMinimized():
            self.backend.update_config(
                {"window_width": self.width(), "window_height": self.height()},
                recheck_vpn=False,
            )
        self.backend.shutdown()
        super().closeEvent(event)


def _acquire_single_instance_mutex() -> Tuple[bool, Any]:
    """Acquire a Windows named mutex to prevent concurrent duplicate instances."""
    if sys.platform != "win32":
        return True, None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        handle = kernel32.CreateMutexW(None, False, "Local\\IRCBookFetcher_SingleInstance_v1")
        if not handle:
            return True, None
        already_exists = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
        if already_exists:
            kernel32.CloseHandle(handle)
            return False, None
        return True, (kernel32, handle)
    except Exception:
        return True, None


def main() -> int:
    parser = argparse.ArgumentParser(description="IRC Book Fetcher modern desktop app")
    parser.add_argument("--smoke-test", action="store_true", help="Initialize app, verify, and exit")
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setApplicationName("IRC Book Fetcher")
    app.setApplicationVersion(APP_VERSION)
    app.setStyle("Fusion")

    mutex_info = None
    if not args.smoke_test:
        acquired, mutex_info = _acquire_single_instance_mutex()
        if not acquired:
            QMessageBox.information(
                None,
                "IRC Book Fetcher Already Running",
                "Another instance of IRC Book Fetcher is already open.",
            )
            return 0

    try:
        win = MainWindow(allow_update_check=not args.smoke_test, smoke_test=args.smoke_test)
        if args.smoke_test:
            vpn = win.backend.vpn_status
            nick = win.backend.engine.irc.identity.nick
            if sys.stdout is not None:
                print(f"SMOKE OK | version={APP_VERSION} vpn={vpn.connected} adapter={vpn.adapter_name} ip={vpn.ipv4} nick={nick}")
            win.close()
            return 0

        win.show()
        return app.exec()
    finally:
        if mutex_info is not None and sys.platform == "win32":
            try:
                kernel32, handle = mutex_info
                kernel32.CloseHandle(handle)
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
