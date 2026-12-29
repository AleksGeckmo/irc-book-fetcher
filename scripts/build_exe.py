"""Build script for standalone, lightweight IRCBookFetcher.exe (window-only, no console)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zlib

SCRIPTS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPTS_DIR.parent
SRC_DIR = PROJECT_ROOT / "src"
ICON_PATH = SRC_DIR / "assets" / "app.ico"
BUILD_TMP = PROJECT_ROOT / "_build_tmp"

# Exclude unused stdlib & Qt modules to keep the executable lean and fast-starting
_EXCLUDED_MODULES = (
    "tkinter",
    "unittest",
    "pydoc",
    "doctest",
    "xmlrpc",
    "ftplib",
    "imaplib",
    "poplib",
    "smtplib",
    "telnetlib",
    "turtle",
    "turtledemo",
    "venv",
    "ensurepip",
    "lib2to3",
    "pdb",
    "cProfile",
    "profile",
    "distutils",
    "setuptools",
    "pip",
    "PySide6.QtNetwork",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtSql",
    "PySide6.QtSvg",
    "PySide6.QtPrintSupport",
    "PySide6.QtOpenGL",
    "PySide6.QtDBus",
    "PySide6.QtTest",
    "PySide6.QtWebSockets",
    "PySide6.QtXml",
    "PySide6.QtMultimedia",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtPdf",
    "PySide6.QtWebChannel",
)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + chunk_type + data + struct.pack("!I", crc)


def _render_icon_png(size: int) -> bytes:
    """Render a crisp rounded blue/purple badge with a white 'B' glyph."""
    glyph = [
        "11110",
        "10001",
        "10001",
        "11110",
        "10001",
        "10001",
        "11110",
    ]
    rows = bytearray()
    radius = size * 0.22
    gw, gh = 5, 7
    scale = max(1, int(round(size * 0.085)))
    ox = (size - gw * scale) // 2
    oy = (size - gh * scale) // 2

    for y in range(size):
        rows.append(0)
        for x in range(size):
            dx = max(radius - x, 0.0, x - (size - 1 - radius))
            dy = max(radius - y, 0.0, y - (size - 1 - radius))
            dist = (dx * dx + dy * dy) ** 0.5
            if dist > radius + 0.5:
                rows.extend((0, 0, 0, 0))
                continue
            alpha = 255 if dist <= radius - 0.5 else int(255 * (radius + 0.5 - dist))
            t = (x + y) / max(1, 2 * (size - 1))
            r = int(79 + (123 - 79) * t)
            g = int(140 + (92 - 140) * t)
            b = 255
            gx = (x - ox) // scale
            gy = (y - oy) // scale
            if 0 <= gx < gw and 0 <= gy < gh and glyph[gy][gx] == "1":
                r, g, b = 255, 255, 255
            rows.extend((r, g, b, alpha))

    ihdr = struct.pack("!IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def generate_ico(out_path: Path) -> None:
    sizes = (32, 64)
    images = [_render_icon_png(s) for s in sizes]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = bytearray()
    for s, data in zip(sizes, images):
        entries.extend(struct.pack("<BBBBHHII", s, s, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    out_path.write_bytes(header + bytes(entries) + b"".join(images))


def build() -> int:
    if not ICON_PATH.exists():
        generate_ico(ICON_PATH)
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--noconsole",
        "--name",
        "IRCBookFetcher",
        "--icon",
        str(ICON_PATH),
        "--paths",
        str(SRC_DIR),
        "--add-data",
        f"{SRC_DIR / 'assets'}{os.pathsep}assets",
        "--distpath",
        str(PROJECT_ROOT),
        "--workpath",
        str(BUILD_TMP),
        "--specpath",
        str(BUILD_TMP),
        "--clean",
    ]
    for mod in _EXCLUDED_MODULES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(SRC_DIR / "app.py"))

    print("Building lightweight IRCBookFetcher.exe...")
    try:
        proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), check=False)
        if proc.returncode == 0:
            exe_path = PROJECT_ROOT / "IRCBookFetcher.exe"
            if exe_path.exists():
                print(f"Built {exe_path} ({exe_path.stat().st_size:,} bytes)")
        return proc.returncode
    finally:
        shutil.rmtree(BUILD_TMP, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(build())
