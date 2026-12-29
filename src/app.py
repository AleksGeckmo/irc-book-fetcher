"""IRC Book Fetcher — Modern Native Qt 6 Desktop Application.

Built with PySide6 (Qt 6) talking directly to the in-process asyncio IRC/DCC
worker and SQLite catalog. Zero browser, zero local HTTP server, zero ports.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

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
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from irc_dcc import BookFetcherEngine
from parser import deduplicate_entries, reparse_entry
from storage import CatalogStore
from vpn_gate import (
    INTERFACE_ANY,
    INTERFACE_AUTO_VPN,
    list_network_interfaces,
    resolve_network_interface,
)

APP_VERSION = "1.0.2"

RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def _resolve_data_dir() -> Path:
    """Use portable exe directory when writable; fall back to %LOCALAPPDATA% (e.g. Program Files)."""
    if not getattr(sys, "frozen", False):
        return Path(__file__).resolve().parent.parent
    exe_dir = Path(sys.executable).resolve().parent
    probe = exe_dir / ".write_test"
    try:
        probe.write_text("", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return exe_dir
    except OSError:
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "IRCBookFetcher"
        base.mkdir(parents=True, exist_ok=True)
        return base


DATA_DIR = _resolve_data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
DB_PATH = DATA_DIR / "catalog.db"
ASSETS_DIR = RESOURCE_DIR / "assets"
ICON_PATH = ASSETS_DIR / "app.ico"
THEME_DARK = "dark"
THEME_LIGHT = "light"
VALID_THEMES = (THEME_DARK, THEME_LIGHT)


def _normalize_theme(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if raw in (THEME_LIGHT, "miku_light", "miku"):
        return THEME_LIGHT
    return THEME_DARK


def _load_theme_pixmap(theme: str) -> QPixmap:
    filename = "theme_light.jpg" if _normalize_theme(theme) == THEME_LIGHT else "theme_dark.png"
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
    padding: 5px 10px;
    color: #f3f0f2;
    min-width: 115px;
}
QComboBox:hover {
    background-color: rgba(48, 22, 33, 220);
    border-color: #e11d48;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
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
    border-color: #fb7185;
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
    padding: 5px 10px;
    color: #0f2429;
    min-width: 115px;
}
QComboBox:hover {
    background-color: rgba(230, 248, 247, 230);
    border-color: #0d9488;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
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
    border-color: #0f766e;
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
"""


def _theme_stylesheet(theme: str) -> str:
    return LIGHT_QSS if _normalize_theme(theme) == THEME_LIGHT else DARK_QSS


class ThemedCanvas(QWidget):
    """Root window canvas painting background art on the right edge (cached per size)."""

    def __init__(self, theme: str = THEME_DARK) -> None:
        super().__init__()
        self.setObjectName("rootCanvas")
        self._theme = _normalize_theme(theme)
        self._pixmap = QPixmap()
        self._scaled_pixmap = QPixmap()
        self._scaled_size = QSize()
        self.set_theme(self._theme)

    def set_theme(self, theme: str) -> None:
        self._theme = _normalize_theme(theme)
        self._pixmap = _load_theme_pixmap(self._theme)
        self._scaled_pixmap = QPixmap()
        self._scaled_size = QSize()
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        is_light = self._theme == THEME_LIGHT
        bg = QColor("#edf4f6") if is_light else QColor("#090a0c")
        painter.fillRect(self.rect(), bg)
        if not self._pixmap.isNull():
            if self._scaled_pixmap.isNull() or self._scaled_size != self.size():
                self._scaled_pixmap = self._pixmap.scaled(
                    self.size(),
                    Qt.KeepAspectRatioByExpanding,
                    Qt.SmoothTransformation,
                )
                self._scaled_size = self.size()
            scaled = self._scaled_pixmap
            painter.setOpacity(0.56 if is_light else 0.62)
            x = self.width() - scaled.width()
            y = (self.height() - scaled.height()) // 2
            painter.drawPixmap(QRect(x, y, scaled.width(), scaled.height()), scaled)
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

    def __init__(self, emit_cb) -> None:
        self._emit_cb = emit_cb
        self._config_lock = threading.Lock()
        self.config = self._load_config()
        self.store = CatalogStore(DB_PATH)
        self.store.mark_interrupted_downloads()
        self.vpn_status = resolve_network_interface(str(self.config.get("network_interface", INTERFACE_AUTO_VPN)))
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

    def _emit(self, event: str, data: dict) -> None:
        try:
            self._emit_cb(event, data)
        except Exception:
            pass

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def _watch_vpn(self) -> None:
        prev_connected = self.vpn_status.connected
        prev_ip = self.vpn_status.ipv4
        while not self._stop_event.wait(3.0):
            iface_setting = str(self.get_config().get("network_interface", INTERFACE_AUTO_VPN))
            status = resolve_network_interface(interface_setting=iface_setting)
            self.vpn_status = status
            if status.connected != prev_connected or status.ipv4 != prev_ip:
                prev_connected = status.connected
                prev_ip = status.ipv4
                self._emit("vpn_status", status.to_dict())
                if not status.connected and self.engine.irc.state in ("connecting", "connected"):
                    self._emit(
                        "log",
                        {
                            "level": "error",
                            "message": "Bound network interface disconnected — cancelling active transfers and dropping IRC session immediately.",
                            "ts": time.time(),
                        },
                    )
                    self.loop.call_soon_threadsafe(self.engine.cancel_active_transfer)
                    asyncio.run_coroutine_threadsafe(self.engine.irc.disconnect(), self.loop)

    def _load_config(self) -> Dict[str, Any]:
        cfg = dict(DEFAULT_CONFIG)
        cfg["saved_channels"] = [dict(c) for c in DEFAULT_CONFIG["saved_channels"]]
        loaded: Dict[str, Any] = {}
        changed = False
        if CONFIG_PATH.exists():
            try:
                raw_loaded = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                if isinstance(raw_loaded, dict):
                    loaded = raw_loaded
                    cfg.update(loaded)
            except Exception:
                pass
        else:
            changed = True
        # Migrate legacy vpn_adapter_match -> network_interface smoothly
        if "network_interface" not in loaded and loaded.get("vpn_adapter_match"):
            cfg["network_interface"] = str(loaded["vpn_adapter_match"])
            changed = True
        if not isinstance(cfg.get("saved_channels"), list) or not cfg["saved_channels"]:
            cfg["saved_channels"] = [dict(c) for c in DEFAULT_CONFIG["saved_channels"]]
            changed = True
        else:
            existing_keys = {
                (str(c.get("server", "")).lower(), str(c.get("channel", "")).lower())
                for c in cfg["saved_channels"]
                if isinstance(c, dict)
            }
            for builtin in DEFAULT_CONFIG["saved_channels"]:
                key = (builtin["server"].lower(), builtin["channel"].lower())
                if key not in existing_keys:
                    cfg["saved_channels"].append(dict(builtin))
                    existing_keys.add(key)
                    changed = True
        if changed:
            CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        return cfg

    def get_config(self) -> Dict[str, Any]:
        with self._config_lock:
            return dict(self.config)

    def update_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._config_lock:
            for k, v in updates.items():
                if k in DEFAULT_CONFIG:
                    self.config[k] = v
            chan = str(self.config.get("channel", "#ebooks")).strip() or "#ebooks"
            self.config["channel"] = chan if chan.startswith("#") else f"#{chan}"
            CONFIG_PATH.write_text(json.dumps(self.config, indent=2), encoding="utf-8")
            copy = dict(self.config)
        self.recheck_vpn()
        return copy

    def recheck_vpn(self) -> dict:
        status = resolve_network_interface(str(self.get_config().get("network_interface", INTERFACE_AUTO_VPN)))
        self.vpn_status = status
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
        self.store.close()


class SettingsDialog(QDialog):
    def __init__(self, parent: QWidget, backend: AppBackend) -> None:
        super().__init__(parent)
        self.backend = backend
        self.setWindowTitle("Settings")
        self.setMinimumWidth(470)
        _apply_dark_titlebar(self, dark=(getattr(parent, "theme", THEME_DARK) == THEME_DARK))

        cfg = backend.get_config()
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(14)

        form = QFormLayout()
        form.setSpacing(10)

        self.server = QLineEdit(str(cfg.get("server", "")))
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(int(cfg.get("port", 6697)))
        self.channel = QLineEdit(str(cfg.get("channel", "#ebooks")))
        self.search_prefix = QLineEdit(str(cfg.get("search_prefix", "@search")))

        iface_row = QHBoxLayout()
        self.iface_combo = QComboBox()
        self._saved_iface = str(cfg.get("network_interface", INTERFACE_AUTO_VPN))
        self._populate_interfaces()
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self._populate_interfaces)
        iface_row.addWidget(self.iface_combo, 1)
        iface_row.addWidget(refresh_btn)

        self.custom_nick = QLineEdit(str(cfg.get("custom_nick", "")))
        self.custom_nick.setPlaceholderText("Used only when Randomize Identity is off")

        self.cooldown = QSpinBox()
        self.cooldown.setRange(0, 120)
        self.cooldown.setSuffix(" s")
        self.cooldown.setValue(int(cfg.get("cooldown_seconds", 10)))
        self.join_settle = QSpinBox()
        self.join_settle.setRange(0, 30)
        self.join_settle.setSuffix(" s")
        self.join_settle.setValue(int(cfg.get("join_settle_seconds", 6)))
        self.search_timeout = QSpinBox()
        self.search_timeout.setRange(10, 300)
        self.search_timeout.setSuffix(" s")
        self.search_timeout.setValue(int(cfg.get("search_timeout_seconds", 90)))
        self.queue_timeout = QSpinBox()
        self.queue_timeout.setRange(15, 600)
        self.queue_timeout.setSuffix(" s")
        self.queue_timeout.setValue(int(cfg.get("queue_wait_timeout_seconds", 180)))
        self.stall_timeout = QSpinBox()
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
        root.addLayout(form)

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
        self.auto_extract = QCheckBox("Auto-extract single-book ZIP archives")
        self.auto_extract.setChecked(bool(cfg.get("auto_extract_book_zips", True)))
        root.addWidget(self.use_tls)
        root.addWidget(self.verify_tls)
        root.addWidget(self.verify_mullvad_exit)
        root.addWidget(self.randomize_id)
        root.addWidget(self.auto_retry)
        root.addWidget(self.auto_extract)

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

    def _browse(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Choose Library Folder", self.download_dir.text())
        if chosen:
            self.download_dir.setText(chosen)

    def _save(self) -> None:
        server = self.server.text().strip()
        download_dir = self.download_dir.text().strip()
        if not server:
            QMessageBox.warning(self, "Invalid Settings", "IRC Server cannot be empty.")
            return
        if not download_dir:
            QMessageBox.warning(self, "Invalid Settings", "Library Folder cannot be empty.")
            return

        prev = self.backend.get_config()
        new_iface = str(self.iface_combo.currentData() or INTERFACE_AUTO_VPN)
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
        target_changed = (
            str(prev.get("server", "")).strip().lower() != server.lower()
            or int(prev.get("port", 6697)) != new_port
            or bool(prev.get("use_tls", True)) != new_tls
        )
        self.backend.update_config(
            {
                "server": server,
                "port": new_port,
                "channel": self.channel.text().strip() or "#ebooks",
                "search_prefix": self.search_prefix.text().strip() or "@search",
                "download_dir": download_dir,
                "network_interface": new_iface,
                "custom_nick": self.custom_nick.text().strip(),
                "join_settle_seconds": int(self.join_settle.value()),
                "cooldown_seconds": int(self.cooldown.value()),
                "search_timeout_seconds": int(self.search_timeout.value()),
                "queue_wait_timeout_seconds": int(self.queue_timeout.value()),
                "transfer_stall_timeout_seconds": int(self.stall_timeout.value()),
                "use_tls": new_tls,
                "verify_tls_cert": self.verify_tls.isChecked(),
                "verify_mullvad_exit_ip": self.verify_mullvad_exit.isChecked(),
                "randomize_identity": self.randomize_id.isChecked(),
                "auto_retry_search": self.auto_retry.isChecked(),
                "auto_extract_book_zips": self.auto_extract.isChecked(),
            }
        )
        if target_changed:
            self.backend.disconnect_irc()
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
        self.port = QSpinBox()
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
        if not srv or not chan:
            QMessageBox.warning(self, "Missing Fields", "Server and Channel are required.")
            return
        if not chan.startswith("#"):
            chan = f"#{chan}"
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
        self.backend.update_config({"saved_channels": list(self.channels)})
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
        self.backend.update_config({"saved_channels": list(self.channels)})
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
    def __init__(self) -> None:
        super().__init__()
        self.bridge = EventBridge()
        self.bridge.event_received.connect(self._handle_event)
        self.backend = AppBackend(self.bridge.event_received.emit)

        self.searches: List[dict] = []
        self.active_search_id: Optional[int] = None
        self.raw_entries: List[dict] = []
        self.deduped_entries: List[dict] = []
        self.visible_entries: List[dict] = []
        self.entries_by_trigger: Dict[str, dict] = {}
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

        self.setWindowTitle("IRC Book Fetcher")
        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))

        screen = QApplication.primaryScreen().availableGeometry()
        w = min(1240, max(960, int(screen.width() * 0.85)))
        h = min(820, max(640, int(screen.height() * 0.85)))
        self.resize(w, h)
        self.setMinimumSize(880, 600)
        self.theme: str = _normalize_theme(self.backend.get_config().get("theme", THEME_DARK))
        _apply_dark_titlebar(self, dark=(self.theme == THEME_DARK))

        self._build_ui()
        self._apply_theme(self.theme, persist=False)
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
        self.notice_lbl.setObjectName("noticeOk")
        self.notice_lbl.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.notice_lbl.setWordWrap(True)
        st_row.addWidget(self.notice_lbl, 1)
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
        self.filter_input.textChanged.connect(self._render_catalog)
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
        self.bot_combo.currentTextChanged.connect(self._render_catalog)
        toolbar.addWidget(self.bot_combo)

        self.dedupe_cb = QCheckBox("Deduplicate")
        self.dedupe_cb.setChecked(True)
        self.dedupe_cb.toggled.connect(self._render_catalog)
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
        self.dl_table.cellDoubleClicked.connect(self._on_download_double_click)
        dhdr = self.dl_table.horizontalHeader()
        dhdr.setHighlightSections(False)
        dhdr.setSectionResizeMode(0, QHeaderView.Interactive)
        self.dl_table.setColumnWidth(0, 260)
        dhdr.setSectionResizeMode(1, QHeaderView.Fixed)
        self.dl_table.setColumnWidth(1, 115)
        dhdr.setSectionResizeMode(2, QHeaderView.Fixed)
        self.dl_table.setColumnWidth(2, 110)
        dhdr.setSectionResizeMode(3, QHeaderView.Fixed)
        self.dl_table.setColumnWidth(3, 165)
        dhdr.setSectionResizeMode(4, QHeaderView.Stretch)
        dl_lay.addWidget(self.dl_table, 1)

        self.tabs.addTab(dl_tab, "Download Queue")

        log_tab = QWidget()
        log_lay = QVBoxLayout(log_tab)
        log_lay.setContentsMargins(10, 8, 10, 8)
        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("logView")
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(300)
        log_lay.addWidget(self.log_view)
        self.tabs.addTab(log_tab, "Activity Log")

        splitter.addWidget(self.tabs)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([500, 195])

        main.addWidget(splitter, 1)

        ver_lbl = QLabel(f"v{APP_VERSION}")
        ver_lbl.setObjectName("versionLabel")
        ver_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        main.addWidget(ver_lbl)

    def _toggle_theme(self) -> None:
        next_theme = THEME_LIGHT if self.theme == THEME_DARK else THEME_DARK
        self._apply_theme(next_theme, persist=True)

    def _apply_theme(self, theme: str, *, persist: bool = True) -> None:
        self.theme = _normalize_theme(theme)
        is_light = self.theme == THEME_LIGHT
        qapp = QApplication.instance()
        if qapp is not None:
            qapp.setStyleSheet(_theme_stylesheet(self.theme))
        self.canvas.set_theme(self.theme)
        self.theme_btn.setText("☾ Dark" if is_light else "☀ Light")
        self.vpn_banner_lbl.setStyleSheet(
            "color: #991b1b; font-weight: 600;" if is_light else "color: #fecaca; font-weight: 600;"
        )
        _apply_dark_titlebar(self, dark=not is_light)
        if persist:
            self.backend.update_config({"theme": self.theme})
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
        self.searches = self.backend.store.list_searches(limit=30)
        self._render_history()
        for s in self.searches:
            if s["status"] == "done":
                self._load_search_entries(int(s["id"]))
                break
        self.downloads = self.backend.store.list_downloads(limit=100)
        self._render_downloads()

    def _tick_elapsed(self) -> None:
        if self._search_started_at is not None:
            elapsed = int(time.time() - self._search_started_at)
            self.status_lbl.setText(f"{self._search_stage_text}  ({elapsed}s)")

    def _handle_event(self, event: str, data: dict) -> None:
        if event == "vpn_status":
            self._render_vpn(data)
        elif event == "irc_status":
            self._render_irc(data)
        elif event == "search_state":
            self._render_search_state(data)
        elif event == "search_complete":
            self.searches = self.backend.store.list_searches(limit=30)
            self._render_history()
            self._load_search_entries(int(data["search_id"]))
        elif event == "downloads_updated":
            self.downloads = data.get("downloads", [])
            self.cooldown_remaining = int(data.get("cooldown_remaining", 0))
            self._render_downloads()
        elif event == "download_progress":
            self.progress_map[int(data["id"])] = data
            self._render_downloads()
        elif event == "log":
            ts = datetime.fromtimestamp(data.get("ts", time.time())).strftime("%H:%M:%S")
            self.log_view.appendPlainText(f"[{ts}] {data.get('message', '')}")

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
        self.irc_pill.style().unpolish(self.irc_pill)
        self.irc_pill.style().polish(self.irc_pill)

    def _render_search_state(self, st: dict) -> None:
        stage = st.get("stage", "idle")
        active = bool(st.get("active"))
        err = st.get("error")
        notice = st.get("notice")

        if active:
            self.search_btn.setText("Searching…")
            self.search_btn.setEnabled(False)
            self.cancel_search_btn.setVisible(True)
            if self._search_started_at is None:
                self._search_started_at = st.get("started_at") or time.time()
        else:
            self._search_started_at = None
            self.cancel_search_btn.setVisible(False)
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
        )
        new_port = int(preset.get("port", 6697))
        new_tls = bool(preset.get("use_tls", True))
        new_target = (
            str(preset.get("server", "")).lower(),
            new_port,
            new_tls,
        )
        self.backend.update_config(
            {
                "server": preset.get("server"),
                "port": new_port,
                "channel": preset.get("channel"),
                "search_prefix": preset.get("search_prefix", "@search"),
                "use_tls": new_tls,
                "verify_tls_cert": bool(preset.get("verify_tls_cert", False)),
            }
        )
        if prev_target != new_target:
            self.backend.disconnect_irc()

    def _open_channels_dialog(self) -> None:
        def _after(saved_preset: Optional[dict]) -> None:
            self._render_channels()
            if saved_preset:
                for i in range(self.channel_combo.count()):
                    if self.channel_combo.itemText(i) == saved_preset.get("name"):
                        self.channel_combo.setCurrentIndex(i)
                        break

        ChannelsDialog(self, self.backend, _after).exec()

    def _render_history(self) -> None:
        self.history_combo.blockSignals(True)
        self.history_combo.clear()
        selected_idx = -1
        for idx, s in enumerate(self.searches):
            self.history_combo.addItem(f"{s['query']}  ({s['result_count']})", int(s["id"]))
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
        if self.active_search_id is None:
            return
        self.backend.store.delete_search(self.active_search_id)
        self.searches = self.backend.store.list_searches(limit=30)
        self.active_search_id = None
        self.raw_entries = []
        self.deduped_entries = []
        self.entries_by_trigger.clear()
        self.selected_triggers.clear()
        for s in self.searches:
            if s["status"] == "done":
                self._load_search_entries(int(s["id"]))
                return
        self._render_history()
        self._render_catalog()

    def _load_search_entries(self, search_id: int) -> None:
        self.active_search_id = search_id
        loaded = self.backend.store.get_search_entries(search_id)
        self.raw_entries = [reparse_entry(e) for e in loaded]
        self.deduped_entries = deduplicate_entries(self.raw_entries)
        self.entries_by_trigger = {e["raw_trigger"]: e for e in self.raw_entries}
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

    def _on_format_combo_changed(self, index: int) -> None:
        key = self.format_combo.itemData(index)
        self.format_filter = str(key or "ALL")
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

    def _render_catalog(self) -> None:
        rows = self._get_visible_entries()
        self.visible_entries = rows
        self.count_badge.setText(f"{len(rows)} book{'' if len(rows) == 1 else 's'}")

        is_miku = self.theme == THEME_LIGHT
        c_title = QColor("#0f2429" if is_miku else "#f3f0f2")
        c_muted = QColor("#365c63" if is_miku else "#ccb0ba")
        c_chk_on = QColor("#0d9488" if is_miku else "#f43f5e")
        c_chk_off = QColor("#77989b" if is_miku else "#876974")
        c_epub = QColor("#0f766e" if is_miku else "#6ee7b7")
        c_epub_alt = QColor("#0d9488" if is_miku else "#86efac")
        c_pdf = QColor("#b45309" if is_miku else "#fbbf24")
        c_audio = QColor("#6d28d9" if is_miku else "#c4b5fd")
        c_other = QColor("#365c63" if is_miku else "#ccb0ba")
        c_size = QColor("#406970" if is_miku else "#b89aa5")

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

            t_item = QTableWidgetItem(str(e.get("title", "")))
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
            is_miku = self.theme == THEME_LIGHT
            chk.setText("☑" if checked else "☐")
            on_col = "#0d9488" if is_miku else "#f43f5e"
            off_col = "#77989b" if is_miku else "#876974"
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

        chosen = menu.exec(self.catalog_table.viewport().mapToGlobal(pos))
        if chosen is act_dl:
            self._enqueue_single(e)
        elif chosen is act_toggle:
            self._toggle_row(row)
        elif act_alts is not None and chosen is act_alts:
            AltBotsDialog(self, e, self._enqueue_single).exec()
        elif chosen is act_copy:
            QApplication.clipboard().setText(str(e.get("raw_trigger", "")))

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
            e = self.entries_by_trigger.get(trig)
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
                    }
                )
        if not items:
            return
        self.backend.enqueue_downloads(items)
        self.selected_triggers.clear()
        self._render_catalog()

    def _render_downloads(self) -> None:
        active_count = sum(1 for d in self.downloads if d.get("status") in ("queued", "requesting", "waiting_bot", "downloading"))
        self.tabs.setTabText(0, f"Download Queue ({active_count})" if active_count else "Download Queue")
        self.cooldown_lbl.setText(f"Next request in {self.cooldown_remaining}s…" if self.cooldown_remaining > 0 else "")

        self.dl_table.setRowCount(len(self.downloads))
        active_pct = 0
        for r, d in enumerate(self.downloads):
            self.dl_table.setRowHeight(r, 32)
            did = int(d["id"])
            p = self.progress_map.get(did, {})
            cur = int(p.get("progress_bytes", d.get("progress_bytes", 0)) or 0)
            tot = int(p.get("total_bytes", d.get("total_bytes", 0)) or 0)
            status = str(d.get("status", ""))
            pct = 100 if status == "done" else (min(100, int((cur / tot) * 100)) if tot > 0 else 0)
            if status == "downloading":
                active_pct = pct
            speed = f" · {_fmt_bytes(p['speed_bps'])}/s" if status == "downloading" and p.get("speed_bps") else ""
            prog_txt = f"{pct}% ({_fmt_bytes(cur)} / {_fmt_bytes(tot)}){speed}" if tot else ("100%" if status == "done" else "—")
            detail = d.get("error") or d.get("output_path") or d.get("notice") or ""

            self.dl_table.setItem(r, 0, QTableWidgetItem(str(d.get("title", ""))))
            self.dl_table.setItem(r, 1, QTableWidgetItem(str(d.get("bot", ""))))
            st_item = QTableWidgetItem(status.replace("_", " ").title())
            st_item.setTextAlignment(Qt.AlignCenter)
            is_miku = self.theme == THEME_LIGHT
            if status == "done":
                st_item.setForeground(QColor("#15803d" if is_miku else "#6ee7b7"))
            elif status == "failed":
                st_item.setForeground(QColor("#b91c1c" if is_miku else "#fda4af"))
            elif status in ("downloading", "waiting_bot", "requesting"):
                st_item.setForeground(QColor("#0d9488" if is_miku else "#f43f5e"))
            self.dl_table.setItem(r, 2, st_item)

            pr_item = QTableWidgetItem(prog_txt)
            pr_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.dl_table.setItem(r, 3, pr_item)
            self.dl_table.setItem(r, 4, QTableWidgetItem(str(detail)))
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
                self.backend.enqueue_downloads([d])

    def _on_download_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self.downloads):
            out = self.downloads[row].get("output_path")
            if out and Path(str(out)).exists() and sys.platform == "win32":
                os.startfile(str(Path(str(out)).parent))  # type: ignore[attr-defined]

    def _open_folder(self) -> None:
        target = Path(str(self.backend.get_config().get("download_dir", str(Path.home() / "Downloads" / "Books"))))
        target.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(target))  # type: ignore[attr-defined]

    def _open_settings(self) -> None:
        SettingsDialog(self, self.backend).exec()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._elapsed_timer.stop()
        self.backend.shutdown()
        super().closeEvent(event)


def main() -> int:
    parser = argparse.ArgumentParser(description="IRC Book Fetcher modern desktop app")
    parser.add_argument("--smoke-test", action="store_true", help="Initialize app, verify, and exit")
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setApplicationName("IRC Book Fetcher")
    app.setApplicationVersion(APP_VERSION)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_QSS)

    win = MainWindow()
    if args.smoke_test:
        vpn = win.backend.vpn_status
        nick = win.backend.engine.irc.identity.nick
        if sys.stdout is not None:
            print(f"SMOKE OK | version={APP_VERSION} vpn={vpn.connected} adapter={vpn.adapter_name} ip={vpn.ipv4} nick={nick}")
        win.close()
        return 0

    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
