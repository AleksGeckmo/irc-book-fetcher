"""Async IRC + Standard (Active) DCC client with Mullvad VPN socket binding.

Network model:
- Standard (Active) DCC (`DCC SEND <file> <ip> <port> <size>` with port > 0):
  The bot listens; this client initiates an OUTBOUND TCP connection bound
  directly to the Mullvad VPN interface IPv4 (`local_addr=(vpn_ip, 0)`).
  Works behind Mullvad with zero port forwarding.
- Passive / Reverse DCC (`port == 0`):
  Requires inbound listening ports (port forwarding), which Mullvad does not
  support. Explicitly rejected with a clear user-facing error instead of hanging.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import zipfile

from etiquette import (
    CHANNEL_BLOCK_KINDS,
    ChannelRoster,
    ThrottleAdvice,
    classify_irc_message,
    compute_reconnect_backoff,
    dpapi_unprotect,
    format_channel_block,
    parse_nickserv_reply,
    parse_throttle_backoff,
    redact_irc_command,
    sanitize_irc_multiline,
    sanitize_irc_text,
)
from identity import Identity, generate_identity, generate_nick
from parser import _make_dedupe_key, extract_text_from_archive, parse_search_results
from storage import CatalogStore
from vpn_gate import (
    INTERFACE_AUTO_VPN,
    VpnGateError,
    assert_bind_ip,
    resolve_network_interface,
    verify_mullvad_exit_ip,
)

EventCallback = Callable[[str, Dict[str, Any]], None]

_PRIMARY_EBOOK_EXTS = {".epub", ".pdf", ".mobi", ".azw3", ".azw", ".kf8", ".fb2", ".djvu", ".cbz", ".cbr"}
_DANGEROUS_EXTS = {
    ".exe", ".bat", ".cmd", ".ps1", ".ps2", ".psc1", ".vbs", ".vbe", ".js", ".jse", ".msi",
    ".msp", ".msu", ".scr", ".lnk", ".url", ".scf", ".hta", ".com", ".pif", ".dll", ".reg",
    ".wsf", ".wsh", ".iso", ".img", ".vhd", ".vhdx", ".cpl", ".msc", ".inf", ".jar", ".py",
    ".pyw", ".gadget", ".jnlp", ".application", ".appref-ms",
}
_WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")  # RFC 6598 / Tailscale
_MAX_SEARCH_DCC_BYTES = 25 * 1024 * 1024      # 25 MB
_MAX_BOOK_DCC_BYTES = 1024 * 1024 * 1024      # 1 GB
_MAX_EXTRACT_BYTES = 512 * 1024 * 1024        # 512 MB
_CTCP_MIN_INTERVAL = 3.0                      # seconds between CTCP replies

_DCC_SEND_RE = re.compile(
    r'^DCC\s+SEND\s+(?:"(?P<qfile>[^"]+)"|(?P<ufile>\S+))\s+'
    r'(?P<ip>\d+)\s+(?P<port>\d+)(?:\s+(?P<size>\d+))?(?:\s+(?P<token>\S+))?$',
    re.IGNORECASE,
)
_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_CTRL_LINE_RE = re.compile(r"[\r\n\x00]+")
_MIRC_COLOR_RE = re.compile(r"\x03(?:\d{1,2}(?:,\d{1,2})?)?|\x02|\x0f|\x16|\x1d|\x1f")


def _strip_mirc_formatting(value: str) -> str:
    return sanitize_irc_text(value)


class ChannelBlockedError(RuntimeError):
    """Raised when a channel is blocked due to KICK, BAN (474), +i (473), +R (477), etc."""


class DccError(RuntimeError):
    """Raised when a DCC offer or transfer fails validation or transmission."""


@dataclass(frozen=True)
class DccOffer:
    sender: str
    filename: str
    ip: str
    port: int
    size: int
    token: Optional[str] = None
    is_reverse: bool = False


def parse_dcc_send(ctcp_body: str, sender: str = "") -> Optional[DccOffer]:
    """Parse a CTCP DCC SEND payload (supports quoted and unquoted filenames)."""
    body = ctcp_body.strip()
    m = _DCC_SEND_RE.match(body)
    if not m:
        return None
    filename = m.group("qfile") or m.group("ufile") or "download.bin"
    filename = os.path.basename(filename.replace("\\", "/")) or "download.bin"
    ip_int = int(m.group("ip"))
    port = int(m.group("port"))
    size = int(m.group("size") or 0)
    token = m.group("token")
    try:
        ip_str = str(ipaddress.IPv4Address(ip_int))
    except ipaddress.AddressValueError:
        return None
    return DccOffer(
        sender=sender,
        filename=filename,
        ip=ip_str,
        port=port,
        size=size,
        token=token,
        is_reverse=(port == 0),
    )


def _is_disallowed_dcc_ip(ip_str: str) -> bool:
    addr = ipaddress.IPv4Address(ip_str)
    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or addr in _CGNAT_NET
    )


def _strip_irc_ctrl(value: str) -> str:
    return _CTRL_LINE_RE.sub("", value or "")


def _sanitize_channel(channel: str) -> str:
    cleaned = re.sub(r"[\s,\x00-\x1f\x7f]+", "", (channel or "").strip())
    if not cleaned:
        return "#ebooks"
    return cleaned if cleaned.startswith("#") else f"#{cleaned}"


def _sanitize_custom_nick(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", str(raw or "").strip())
    return re.sub(r"^[^A-Za-z]+", "", cleaned)[:12]


def sanitize_filename(name: str) -> str:
    base = os.path.basename((name or "download.bin").replace("\\", "/")).strip()
    base = _INVALID_WIN_CHARS_RE.sub("_", base).rstrip(" .")
    if not base:
        return "download.bin"
    p = Path(base)
    stem, suffix = p.stem.rstrip(" ."), p.suffix.rstrip(" .")
    if len(suffix) > 20:
        suffix = suffix[:20]
    first_part = base.split(".", 1)[0].rstrip(" .").upper()
    if first_part in _WIN_RESERVED_NAMES or stem.upper() in _WIN_RESERVED_NAMES:
        stem = f"_{stem}" if stem else "_file"
    max_stem = max(1, 160 - len(suffix))
    if len(stem) > max_stem:
        stem = stem[:max_stem].rstrip(" .")
    return f"{stem}{suffix}" or "download.bin"


def _reject_dangerous_extension(filename: str) -> None:
    ext = Path(sanitize_filename(filename)).suffix.lower()
    if ext in _DANGEROUS_EXTS:
        raise DccError(f"Blocked potentially dangerous file type '{ext}' from bot.")


def unique_dest_path(directory: Path, filename: str) -> Path:
    safe = sanitize_filename(filename)
    candidate = directory / safe
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    i = 2
    while True:
        alt = directory / f"{stem} ({i}){suffix}"
        if not alt.exists():
            return alt
        i += 1


def _verify_file_header(path: Path, expected_ext: str) -> None:
    ext = expected_ext.lower()
    with path.open("rb") as fh:
        head = fh.read(8)
    if not head:
        raise DccError("Downloaded file is empty.")
    if ext in (".zip", ".epub", ".cbz", ".docx") and head[:2] != b"PK":
        raise DccError(f"File header mismatch for {ext} (expected ZIP/EPUB signature).")
    if ext == ".pdf" and not head.startswith(b"%PDF-"):
        raise DccError("File header mismatch for .pdf (missing %PDF- signature).")
    if ext == ".rar" and not head.startswith(b"Rar!"):
        raise DccError("File header mismatch for .rar (missing Rar! signature).")


def _resolve_output_dir(base_dir: Path, author: str, organize_by_author: bool) -> Path:
    if organize_by_author and author and author.strip() not in ("", "—", "Unknown"):
        sub = sanitize_filename(author).strip(" .")
        if sub:
            target = base_dir / sub
            if target.resolve().parent == base_dir.resolve():
                return target
    return base_dir


def _build_clean_filename(title: str, author: str, ext: str) -> str:
    t = (title or "").strip()
    a = (author or "").strip()
    if a and a not in ("—", "Unknown"):
        base = f"{a} - {t}"
    else:
        base = t
    return sanitize_filename(f"{base}{ext}")


def _validate_book_zip_safety(zip_path: Path) -> None:
    """Inspect ZIP archive for dangerous members, ZIP bombs, or corruption; delete on failure."""
    if zip_path.suffix.lower() != ".zip":
        return
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            total_uncompressed = 0
            for m in members:
                ext = Path(sanitize_filename(m.filename)).suffix.lower()
                if ext in _DANGEROUS_EXTS:
                    zf.close()
                    zip_path.unlink(missing_ok=True)
                    raise DccError(f"Blocked ZIP containing dangerous file type '{ext}'.")
                if m.file_size > _MAX_EXTRACT_BYTES:
                    zf.close()
                    zip_path.unlink(missing_ok=True)
                    raise DccError(
                        f"Blocked oversized ZIP member ({m.file_size:,} B exceeds {_MAX_EXTRACT_BYTES:,} B)."
                    )
                total_uncompressed += max(0, int(m.file_size))
                if total_uncompressed > _MAX_EXTRACT_BYTES:
                    zf.close()
                    zip_path.unlink(missing_ok=True)
                    raise DccError(
                        f"Blocked oversized ZIP archive (total exceeds {_MAX_EXTRACT_BYTES:,} B)."
                    )
    except DccError:
        zip_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        zip_path.unlink(missing_ok=True)
        raise DccError(f"Rejected corrupt or unreadable ZIP archive: {exc}") from exc


def _maybe_extract_single_book_zip(zip_path: Path, dest_dir: Path) -> Path:
    """Validate ZIP safety and extract a single ebook file into dest_dir."""
    if zip_path.suffix.lower() != ".zip":
        return zip_path
    _validate_book_zip_safety(zip_path)
    target_path: Optional[Path] = None
    try:
        dest_resolved = dest_dir.resolve()
        with zipfile.ZipFile(zip_path, "r") as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            primary = [m for m in members if Path(m.filename).suffix.lower() in _PRIMARY_EBOOK_EXTS]
            if len(primary) == 1:
                member = primary[0]
            elif len(primary) == 0:
                txts = [m for m in members if Path(m.filename).suffix.lower() == ".txt"]
                if len(txts) != 1:
                    return zip_path
                member = txts[0]
            else:
                return zip_path
            target_name = sanitize_filename(member.filename)
            target_path = unique_dest_path(dest_dir, target_name)
            if target_path.resolve().parent != dest_resolved:
                zf.close()
                zip_path.unlink(missing_ok=True)
                raise DccError("Rejected unsafe extraction path inside ZIP.")
            written = 0
            with zf.open(member, "r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > _MAX_EXTRACT_BYTES:
                        dst.close()
                        target_path.unlink(missing_ok=True)
                        zf.close()
                        zip_path.unlink(missing_ok=True)
                        raise DccError(
                            f"Aborted ZIP extraction: exceeded safe size limit ({_MAX_EXTRACT_BYTES:,} B)."
                        )
                    dst.write(chunk)
        _verify_file_header(target_path, target_path.suffix)
        zip_path.unlink(missing_ok=True)
        return target_path
    except DccError:
        if target_path is not None:
            target_path.unlink(missing_ok=True)
        zip_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if target_path is not None:
            target_path.unlink(missing_ok=True)
        zip_path.unlink(missing_ok=True)
        raise DccError(f"Failed to extract ZIP archive safely: {exc}") from exc


class IrcDccClient:
    """Single-connection async IRC client with socket binding and DCC receive."""

    def __init__(
        self,
        config_getter: Callable[[], dict],
        emit: EventCallback,
        *,
        allow_loopback_for_tests: bool = False,
        local_ip_override: Optional[str] = None,
        verify_exit_ip: bool = True,
        enforce_settle_in_tests: bool = False,
    ) -> None:
        self._config_getter = config_getter
        self._emit = emit
        self._allow_loopback_for_tests = allow_loopback_for_tests
        self._local_ip_override = local_ip_override
        self._verify_exit_ip = bool(verify_exit_ip and not allow_loopback_for_tests and not local_ip_override)
        self._enforce_settle_in_tests = bool(enforce_settle_in_tests)

        self.identity: Identity = generate_identity()
        self.current_nick: str = self.identity.nick
        self.bound_ip: Optional[str] = None
        self._connected_target: Optional[Tuple[str, int, bool, bool, str]] = None
        self._server_host: str = ""
        self.state: str = "disconnected"  # disconnected | connecting | connected | error
        self.last_error: Optional[str] = None
        self.joined_channels: Set[str] = set()
        self._last_active_channel: str = ""

        # Good-citizen IRC etiquette state
        self.roster = ChannelRoster()
        self.channel_topics: Dict[str, Dict[str, Any]] = {}
        self.channel_blocks: Dict[str, Dict[str, Any]] = {}
        self.motd_lines: List[str] = []
        self._motd_buf: List[str] = []
        self._reconnect_failures: int = 0
        self._last_disconnect_at: float = 0.0
        self._throttle_until: float = 0.0
        self._throttle_reason: str = ""
        self._throttle_scope: str = ""
        self._nickserv_evt: Optional[asyncio.Event] = None
        self._nickserv_result: Optional[str] = None
        self._nickserv_service: str = "NickServ"

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._read_task: Optional[asyncio.Task] = None
        self._closing: bool = False
        self._write_lock = asyncio.Lock()
        self._connect_lock = asyncio.Lock()

        self._registered_evt = asyncio.Event()
        self._names_events: Dict[str, asyncio.Event] = {}
        self._join_errors: Dict[str, str] = {}
        self._nick_retries: int = 0
        self._dcc_queue: asyncio.Queue[DccOffer] = asyncio.Queue()
        self._notice_callbacks: List[Callable[..., None]] = []
        self._throttle_callbacks: List[Callable[[ThrottleAdvice, str], None]] = []
        self._block_callbacks: List[Callable[[dict], None]] = []
        self._last_ctcp_reply: float = 0.0

    def status_dict(self) -> dict:
        return {
            "state": self.state,
            "nick": self.current_nick,
            "identity": self.identity.to_dict(),
            "bound_ip": self.bound_ip,
            "joined_channels": sorted(self.joined_channels),
            "last_error": self.last_error,
            "blocked_channels": sorted(self.channel_blocks.keys()),
        }

    def add_throttle_callback(self, cb: Callable[[ThrottleAdvice, str], None]) -> None:
        self._throttle_callbacks.append(cb)

    def remove_throttle_callback(self, cb: Callable[[ThrottleAdvice, str], None]) -> None:
        if cb in self._throttle_callbacks:
            self._throttle_callbacks.remove(cb)

    def add_block_callback(self, cb: Callable[[dict], None]) -> None:
        self._block_callbacks.append(cb)

    def remove_block_callback(self, cb: Callable[[dict], None]) -> None:
        if cb in self._block_callbacks:
            self._block_callbacks.remove(cb)

    def get_channel_block(self, channel: str) -> Optional[dict]:
        if not channel:
            return None
        return self.channel_blocks.get(_sanitize_channel(channel).lower())

    def clear_channel_block(self, channel: Optional[str] = None) -> None:
        if channel is None:
            self.channel_blocks.clear()
        else:
            self.channel_blocks.pop(_sanitize_channel(channel).lower(), None)
        self._emit_status()

    def get_throttle_remaining(self) -> Tuple[float, str]:
        rem = self._throttle_until - time.monotonic()
        if rem <= 0:
            return 0.0, ""
        return rem, self._throttle_reason

    def _record_throttle(self, advice: ThrottleAdvice, sender: str, *, emit_log: bool = True) -> None:
        now = time.monotonic()
        new_until = now + float(advice.delay_seconds)
        if new_until > self._throttle_until:
            self._throttle_until = new_until
            self._throttle_reason = f"[{sender}] {advice.reason}" if sender else advice.reason
            self._throttle_scope = advice.scope
        if emit_log:
            self._log(
                "warn",
                f"Rate-limit / backoff ({advice.delay_seconds}s, {advice.scope}): {self._throttle_reason}",
            )
        self._emit(
            "throttle_backoff",
            {
                "delay_seconds": advice.delay_seconds,
                "reason": self._throttle_reason,
                "scope": advice.scope,
                "is_hard_block": advice.is_hard_block,
                "ts": time.time(),
            },
        )
        for cb in list(self._throttle_callbacks):
            try:
                cb(advice, sender)
            except Exception:
                pass

    def _record_channel_block(
        self,
        *,
        kind: str,
        channel: str,
        reason: str,
        actor: str = "",
        severity: str = "error",
    ) -> dict:
        chan = _sanitize_channel(channel)
        clean_reason = sanitize_irc_text(reason, max_len=300)
        clean_actor = sanitize_irc_text(actor, max_len=64)
        message = format_channel_block(kind, chan, clean_reason, actor=clean_actor)
        block = {
            "kind": kind,
            "channel": chan,
            "actor": clean_actor,
            "reason": clean_reason,
            "message": message,
            "severity": severity,
            "ts": time.time(),
        }
        self.channel_blocks[chan.lower()] = block
        self._emit("channel_alert", dict(block))
        self._emit(
            "channel_notice",
            {
                "category": "alert",
                "sender": clean_actor or self._server_host or "server",
                "channel": chan,
                "text": message,
                "ts": block["ts"],
                "severity": severity,
                "unread": True,
            },
        )
        for cb in list(self._block_callbacks):
            try:
                cb(block)
            except Exception:
                pass
        return block

    def add_notice_callback(self, cb: Callable[[str, str], None]) -> None:
        self._notice_callbacks.append(cb)

    def remove_notice_callback(self, cb: Callable[[str, str], None]) -> None:
        if cb in self._notice_callbacks:
            self._notice_callbacks.remove(cb)

    def drain_dcc_queue(self) -> None:
        while not self._dcc_queue.empty():
            try:
                self._dcc_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

    def _resolve_bind_ip(self) -> Optional[str]:
        if self._local_ip_override:
            return self._local_ip_override
        cfg = self._config_getter()
        iface = str(cfg.get("network_interface") or INTERFACE_AUTO_VPN)
        return assert_bind_ip(interface_setting=iface)

    def _should_verify_mullvad_exit(self, vpn_ip: Optional[str], cfg: dict) -> bool:
        if not self._verify_exit_ip or not vpn_ip:
            return False
        if not bool(cfg.get("verify_mullvad_exit_ip", True)):
            return False
        iface = str(cfg.get("network_interface") or INTERFACE_AUTO_VPN)
        status = resolve_network_interface(iface)
        return bool(status.adapter_name and "mullvad" in status.adapter_name.lower())

    def _log(self, level: str, message: str) -> None:
        self._emit("log", {"level": level, "message": message, "ts": time.time()})

    def _emit_status(self) -> None:
        self._emit("irc_status", self.status_dict())

    async def ensure_connected(self, channel: Optional[str] = None) -> Optional[str]:
        """Ensure IRC is connected (bound to configured interface) and joined to channel."""
        cfg = self._config_getter()
        target_channel = _sanitize_channel(channel or str(cfg.get("channel") or "#ebooks"))
        self._last_active_channel = target_channel

        existing_block = self.get_channel_block(target_channel)
        if existing_block is not None:
            raise ChannelBlockedError(existing_block["message"])

        async with self._connect_lock:
            existing_block = self.get_channel_block(target_channel)
            if existing_block is not None:
                raise ChannelBlockedError(existing_block["message"])

            vpn_ip = self._resolve_bind_ip()
            use_tls = bool(cfg.get("use_tls", True))
            verify_tls = bool(cfg.get("verify_tls_cert", False)) if use_tls else False
            custom_nick = "" if bool(cfg.get("randomize_identity", True)) else _sanitize_custom_nick(str(cfg.get("custom_nick", "")))
            want_target = (
                str(cfg.get("server", "irc.irchighway.net")).strip().lower(),
                int(cfg.get("port", 6697)),
                use_tls,
                verify_tls,
                custom_nick,
            )
            if (
                self.state == "connected"
                and self._writer is not None
                and not self._writer.is_closing()
                and self.bound_ip == vpn_ip
                and self._connected_target == want_target
            ):
                if target_channel.lower() not in {c.lower() for c in self.joined_channels}:
                    # Politely PART any previous channels on the same server before switching
                    for old_chan in list(self.joined_channels):
                        if old_chan.lower() != target_channel.lower():
                            await self._part_channel_unlocked(old_chan, reason="Switching channels")
                    await self._join_channel(target_channel)
                return vpn_ip

            if self._writer is not None:
                await self._disconnect_unlocked(silent=True)

            await self._connect_unlocked(vpn_ip, cfg)
            await self._join_channel(target_channel)
            return vpn_ip

    async def _maybe_identify_nickserv(self, cfg: dict) -> None:
        """Optionally identify to NickServ after 001 welcome and before JOIN."""
        if not bool(cfg.get("nickserv_enabled", False)):
            return
        if bool(cfg.get("randomize_identity", True)):
            return
        custom_nick = _sanitize_custom_nick(str(cfg.get("custom_nick", "")))
        if not custom_nick or self.current_nick.lower() != custom_nick.lower():
            self._log("warn", "Skipped NickServ IDENTIFY because the requested custom nick was unavailable.")
            return
        token = str(cfg.get("nickserv_password_dpapi") or "").strip()
        if not token:
            return
        try:
            password = dpapi_unprotect(token)
        except Exception as exc:
            msg = f"Could not unlock saved NickServ password ({exc}). Re-enter it in Settings."
            self._log("warn", msg)
            self._emit(
                "channel_alert",
                {
                    "kind": "nickserv_error",
                    "channel": "",
                    "actor": "NickServ",
                    "reason": msg,
                    "message": msg,
                    "severity": "warn",
                    "ts": time.time(),
                },
            )
            return
        if not password:
            return

        service = re.sub(r"[\s\r\n\x00]+", "", str(cfg.get("nickserv_service") or "NickServ").strip()) or "NickServ"
        self._nickserv_service = service
        self._nickserv_result = None
        evt = asyncio.Event()
        self._nickserv_evt = evt
        try:
            self._log("info", f"Identifying with {service} as {self.current_nick}...")
            await self._send_raw(f"PRIVMSG {service} :IDENTIFY {password}")
            wait_sec = 1.5 if self._allow_loopback_for_tests else 6.0
            try:
                await asyncio.wait_for(evt.wait(), timeout=wait_sec)
            except asyncio.TimeoutError:
                self._log("warn", f"No immediate confirmation from {service}; continuing.")
            if self._nickserv_result == "ok":
                self._log("info", f"{service} identification accepted.")
            elif self._nickserv_result == "fail":
                msg = f"{service} rejected the credentials for {self.current_nick}. Check Settings -> NickServ Identify."
                self._log("error", msg)
                self._emit(
                    "channel_alert",
                    {
                        "kind": "nickserv_failed",
                        "channel": "",
                        "actor": service,
                        "reason": msg,
                        "message": msg,
                        "severity": "warn",
                        "ts": time.time(),
                    },
                )
        finally:
            self._nickserv_evt = None

    async def _connect_unlocked(self, vpn_ip: Optional[str], cfg: dict) -> None:
        host = str(cfg.get("server", "irc.irchighway.net")).strip()
        port = int(cfg.get("port", 6697))
        use_tls = bool(cfg.get("use_tls", True))
        verify_tls = bool(cfg.get("verify_tls_cert", False)) if use_tls else False
        randomize_id = bool(cfg.get("randomize_identity", True))
        custom_nick = "" if randomize_id else _sanitize_custom_nick(str(cfg.get("custom_nick", "")))

        # Anti-hammer reconnect backoff after unexpected disconnects/errors
        if not self._allow_loopback_for_tests and self._reconnect_failures > 0:
            backoff = compute_reconnect_backoff(self._reconnect_failures)
            elapsed = time.monotonic() - self._last_disconnect_at
            remaining = backoff - elapsed
            if remaining > 0.5:
                self._log(
                    "info",
                    f"Waiting {int(round(remaining))}s before reconnecting (polite anti-flood backoff)...",
                )
                await asyncio.sleep(remaining)

        self.state = "connecting"
        self.last_error = None
        self.bound_ip = vpn_ip
        self._server_host = host
        self._connected_target = (host.lower(), port, use_tls, verify_tls, custom_nick)
        self._closing = False
        self._nick_retries = 0
        self._join_errors.clear()
        self.joined_channels.clear()
        self.roster.clear()
        self._motd_buf = []
        self._registered_evt = asyncio.Event()
        if randomize_id or not custom_nick:
            self.current_nick = self.identity.nick
        else:
            self.current_nick = custom_nick
        self._emit_status()

        if self._should_verify_mullvad_exit(vpn_ip, cfg):
            assert vpn_ip is not None
            self._log("info", f"Verifying Mullvad exit IP on {vpn_ip}...")
            try:
                exit_info = await asyncio.to_thread(verify_mullvad_exit_ip, vpn_ip)
            except VpnGateError as exc:
                self.state = "error"
                self.last_error = str(exc)
                self._emit_status()
                raise
            loc = ", ".join(p for p in (exit_info.get("city"), exit_info.get("country")) if p)
            self._log("info", f"Verified Mullvad exit IP: {exit_info.get('ip')} ({loc})")

        via = vpn_ip if vpn_ip else "OS default route"
        self._log("info", f"Connecting to {host}:{port} ({'TLS' if use_tls else 'plain'}) via {via}...")

        ssl_ctx = None
        if use_tls:
            ssl_ctx = ssl.create_default_context()
            if not bool(cfg.get("verify_tls_cert", False)):
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

        conn_kwargs: Dict[str, Any] = {
            "host": host,
            "port": port,
            "ssl": ssl_ctx,
            "server_hostname": host if use_tls else None,
            "family": socket.AF_INET,
        }
        if vpn_ip:
            conn_kwargs["local_addr"] = (vpn_ip, 0)

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(**conn_kwargs),
                timeout=25,
            )
        except Exception as exc:
            self._reconnect_failures += 1
            self._last_disconnect_at = time.monotonic()
            self.state = "error"
            detail = str(exc).strip() or type(exc).__name__
            if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError)):
                detail = f"{detail} (server dropped connection during handshake — try switching your VPN location)"
            self.last_error = f"Connection failed: {detail}"
            self._emit_status()
            raise RuntimeError(self.last_error) from exc

        self._reader = reader
        self._writer = writer
        self._read_task = asyncio.create_task(self._read_loop())

        await self._send_raw(f"NICK {self.current_nick}")
        await self._send_raw(f"USER {self.identity.user} 0 * :{self.identity.realname}")

        try:
            await asyncio.wait_for(self._registered_evt.wait(), timeout=35)
        except asyncio.TimeoutError as exc:
            self._reconnect_failures += 1
            self._last_disconnect_at = time.monotonic()
            err = self.last_error or "Timed out waiting for IRC server registration."
            await self._disconnect_unlocked(silent=True)
            self.state = "error"
            self.last_error = err
            self._emit_status()
            raise RuntimeError(err) from exc

        if self.state != "connected":
            self._reconnect_failures += 1
            self._last_disconnect_at = time.monotonic()
            err = self.last_error or "Disconnected during IRC registration."
            await self._disconnect_unlocked(silent=True)
            self.state = "error"
            self.last_error = err
            self._emit_status()
            raise RuntimeError(err)

        await self._maybe_identify_nickserv(cfg)

    async def _part_channel_unlocked(self, channel: str, reason: str = "Leaving") -> None:
        chan = _sanitize_channel(channel)
        safe_reason = _strip_irc_ctrl(reason) or "Leaving"
        if self._writer is not None and not self._writer.is_closing():
            try:
                await self._send_raw(f"PART {chan} :{safe_reason}")
            except Exception:
                pass
        self.joined_channels = {c for c in self.joined_channels if c.lower() != chan.lower()}
        self.roster.clear(chan)
        self._emit_status()

    async def _join_channel(self, channel: str) -> None:
        chan = _sanitize_channel(channel)
        key = chan.lower()
        existing_block = self.get_channel_block(chan)
        if existing_block is not None:
            raise ChannelBlockedError(existing_block["message"])

        self._join_errors.pop(key, None)
        evt = asyncio.Event()
        self._names_events[key] = evt
        self._log("info", f"Joining {chan}...")
        try:
            await self._send_raw(f"JOIN {chan}")
            try:
                await asyncio.wait_for(evt.wait(), timeout=20)
            except asyncio.TimeoutError:
                # Some servers don't send 366 immediately or channel may be delayed
                self._log("warn", f"Timed out waiting for /NAMES on {chan}; continuing.")
        finally:
            self._names_events.pop(key, None)
        if key in self._join_errors:
            err = self._join_errors.pop(key)
            if key in self.channel_blocks:
                raise ChannelBlockedError(err)
            raise RuntimeError(err)
        if not self._allow_loopback_for_tests or self._enforce_settle_in_tests:
            raw_settle = float(self._config_getter().get("join_settle_seconds", 6.0))
            settle = max(0.0, raw_settle)
            if settle > 0:
                self._log("info", f"Settling in {chan} ({settle:.0f}s polite join delay)...")
                await asyncio.sleep(settle)
        if key in self.channel_blocks:
            raise ChannelBlockedError(self.channel_blocks[key]["message"])
        if self.state != "connected":
            raise RuntimeError(self.last_error or "Disconnected while joining channel.")
        self.joined_channels.add(chan)
        self._emit_status()

    async def disconnect(self) -> None:
        async with self._connect_lock:
            self.channel_blocks.clear()
            self._reconnect_failures = 0
            await self._disconnect_unlocked(silent=False)

    async def _disconnect_unlocked(self, silent: bool = False) -> None:
        self._closing = True
        writer = self._writer
        task = self._read_task
        chans_to_part = sorted(self.joined_channels)
        self._writer = None
        self._reader = None
        self._read_task = None
        self._connected_target = None
        self.joined_channels.clear()
        self.roster.clear()

        if writer is not None and not writer.is_closing():
            try:
                for ch in chans_to_part:
                    writer.write(f"PART {_sanitize_channel(ch)} :Leaving\r\n".encode("utf-8", errors="replace"))
                writer.write(b"QUIT :Leaving\r\n")
                await asyncio.wait_for(writer.drain(), timeout=2)
            except Exception:
                pass
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except Exception:
                pass

        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

        if not silent:
            self.state = "disconnected"
            self._emit_status()
            self._log("info", "Disconnected from IRC.")

    async def _send_raw(self, line: str) -> None:
        writer = self._writer
        if writer is None or writer.is_closing():
            raise RuntimeError("IRC connection is closed.")
        safe_line = _strip_irc_ctrl(line)
        if not safe_line:
            return
        async with self._write_lock:
            writer.write((safe_line + "\r\n").encode("utf-8", errors="replace"))
            await writer.drain()

    async def send_privmsg(self, target: str, message: str) -> None:
        safe_target = re.sub(r"[\s\r\n\x00]+", "", target or "")
        safe_msg = _strip_irc_ctrl(message)
        if not safe_target or not safe_msg:
            return
        await self._send_raw(f"PRIVMSG {safe_target} :{safe_msg}")

    async def _read_loop(self) -> None:
        reader = self._reader
        assert reader is not None
        try:
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line:
                    await self._handle_line(line)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            if self._closing and (
                isinstance(exc, (OSError, ssl.SSLError))
                or "APPLICATION_DATA_AFTER_CLOSE_NOTIFY" in str(exc)
            ):
                return
            self.last_error = f"IRC socket error: {exc}"
            self._log("error", self.last_error)
        finally:
            if not self._closing:
                self._reconnect_failures += 1
                self._last_disconnect_at = time.monotonic()
            if self._writer is not None:
                try:
                    self._writer.close()
                except Exception:
                    pass
                self._writer = None
            self.joined_channels.clear()
            self.roster.clear()
            if not self._registered_evt.is_set():
                self._registered_evt.set()
            if self._nickserv_evt is not None and not self._nickserv_evt.is_set():
                self._nickserv_evt.set()
            if self.state != "error":
                self.state = "disconnected"
            self._emit_status()

    async def _handle_line(self, line: str) -> None:
        if line.startswith("PING "):
            token = line[5:]
            await self._send_raw(f"PONG {token}")
            return

        if line.startswith("ERROR "):
            reason = sanitize_irc_text(line[6:].lstrip(":"), max_len=300)
            low = reason.lower()
            if any(k in low for k in ("k-line", "g-line", "banned", "blacklist", "rbl", "drone", "proxy", "vpn")):
                self.last_error = (
                    f"Exit IP rejected by server ({reason}). "
                    "Try switching your VPN exit location and retry."
                )
            else:
                self.last_error = f"Server closed connection: {reason}"
            self._reconnect_failures += 1
            self._last_disconnect_at = time.monotonic()
            self.state = "error"
            self._log("error", self.last_error)
            self._emit(
                "channel_alert",
                {
                    "kind": "server_error",
                    "channel": "",
                    "actor": self._server_host or "server",
                    "reason": reason,
                    "message": self.last_error,
                    "severity": "error",
                    "ts": time.time(),
                },
            )
            self._registered_evt.set()
            self._emit_status()
            return

        prefix = ""
        rest = line
        if line.startswith(":"):
            parts = line[1:].split(" ", 1)
            prefix = parts[0]
            rest = parts[1] if len(parts) > 1 else ""

        sender = prefix.split("!", 1)[0] if prefix else ""

        trailing = ""
        if " :" in rest:
            head, trailing = rest.split(" :", 1)
        else:
            head = rest

        tokens = head.split()
        if not tokens:
            return
        cmd = tokens[0].upper()
        args = tokens[1:]

        if cmd == "001":
            self.state = "connected"
            self._nick_retries = 0
            self._reconnect_failures = 0
            if sender:
                self._server_host = sender
            if args:
                self.current_nick = args[0]
            self._log("info", f"Connected to IRC as {self.current_nick} (via {self.bound_ip or 'OS default'}).")
            self._registered_evt.set()
            self._emit_status()
        elif cmd == "433":
            self._nick_retries += 1
            if self._nick_retries > 5:
                self.state = "error"
                self.last_error = "Failed to claim an available IRC nickname after multiple attempts."
                self._log("error", self.last_error)
                self._registered_evt.set()
                self._emit_status()
                return
            new_nick = generate_nick()
            self.current_nick = new_nick
            self._log("warn", f"Nickname in use; retrying as {new_nick}.")
            await self._send_raw(f"NICK {new_nick}")
        elif cmd == "NICK":
            new_nick = trailing or (args[0] if args else "")
            if new_nick and sender:
                self.roster.handle_nick_change(sender, new_nick)
            if new_nick and sender.lower() == self.current_nick.lower():
                self.current_nick = new_nick
                self._emit_status()
        elif cmd == "PART":
            parted = args[0] if args else trailing
            if parted and sender:
                self.roster.remove_nick(sender, parted)
            if parted and sender.lower() == self.current_nick.lower():
                self.joined_channels = {c for c in self.joined_channels if c.lower() != parted.lower()}
                self.roster.clear(parted)
                self._emit_status()
        elif cmd == "QUIT":
            if sender:
                self.roster.remove_nick(sender)
        elif cmd == "KICK" and len(args) >= 2:
            kicked_chan = args[0]
            kicked_nick = args[1]
            if kicked_nick.lower() == self.current_nick.lower():
                self.joined_channels = {c for c in self.joined_channels if c.lower() != kicked_chan.lower()}
                self.roster.clear(kicked_chan)
                clean_reason = sanitize_irc_text(trailing, max_len=300) or "no reason"
                self._log("warn", f"Kicked from {kicked_chan} by {sender or 'op'}: {clean_reason}")
                self._record_channel_block(
                    kind="kick",
                    channel=kicked_chan,
                    reason=clean_reason,
                    actor=sender,
                    severity="error",
                )
                self._emit_status()
            else:
                self.roster.remove_nick(kicked_nick, kicked_chan)
        elif cmd == "375":
            self._motd_buf = []
        elif cmd == "372":
            motd_line = trailing[2:] if trailing.startswith("- ") else trailing
            self._motd_buf.append(motd_line)
        elif cmd == "376":
            motd_text = sanitize_irc_multiline(self._motd_buf)
            self._motd_buf = []
            if motd_text:
                self.motd_lines = [ln for ln in motd_text.splitlines() if ln]
                self._emit(
                    "channel_notice",
                    {
                        "category": "motd",
                        "sender": sender or self._server_host or "server",
                        "channel": "",
                        "text": motd_text,
                        "ts": time.time(),
                        "severity": "info",
                        "unread": False,
                    },
                )
        elif cmd == "332" and len(args) >= 2:
            chan = args[1]
            clean_topic = sanitize_irc_text(trailing, max_len=600)
            info = self.channel_topics.get(chan.lower(), {"channel": chan})
            info.update({"channel": chan, "topic": clean_topic, "is_update": False, "ts": time.time()})
            self.channel_topics[chan.lower()] = info
            self._log("info", f"Topic [{chan}]: {clean_topic}")
            self._emit("channel_topic", dict(info))
            if clean_topic:
                self._emit(
                    "channel_notice",
                    {
                        "category": "topic",
                        "sender": sender or self._server_host or "server",
                        "channel": chan,
                        "text": clean_topic,
                        "ts": info["ts"],
                        "severity": "info",
                        "unread": True,
                    },
                )
        elif cmd == "333" and len(args) >= 4:
            chan = args[1]
            set_by = sanitize_irc_text(args[2].split("!", 1)[0], max_len=64)
            set_at = int(args[3]) if args[3].isdigit() else 0
            info = self.channel_topics.get(chan.lower())
            if info is not None:
                info["set_by"] = set_by
                info["set_at"] = set_at
                self._emit("channel_topic", dict(info))
        elif cmd == "TOPIC" and len(args) >= 1:
            chan = args[0]
            clean_topic = sanitize_irc_text(trailing, max_len=600)
            clean_sender = sanitize_irc_text(sender, max_len=64)
            now_ts = time.time()
            info = {
                "channel": chan,
                "topic": clean_topic,
                "set_by": clean_sender,
                "set_at": int(now_ts),
                "is_update": True,
                "ts": now_ts,
            }
            self.channel_topics[chan.lower()] = info
            self._log("info", f"Topic updated [{chan}] by {clean_sender or 'op'}: {clean_topic or '(cleared)'}")
            self._emit("channel_topic", dict(info))
            self._emit(
                "channel_notice",
                {
                    "category": "topic",
                    "sender": clean_sender or "op",
                    "channel": chan,
                    "text": f"Topic changed: {clean_topic}" if clean_topic else "Topic cleared.",
                    "ts": now_ts,
                    "severity": "info",
                    "unread": True,
                },
            )
        elif cmd == "353" and len(args) >= 3:
            self.roster.ingest_names(args[2], trailing)
        elif cmd == "MODE" and len(args) >= 2 and args[0].startswith("#"):
            self.roster.apply_mode(args[0], args[1], args[2:])
        elif cmd == "366" and len(args) >= 2:
            chan = args[1].lower()
            evt = self._names_events.get(chan)
            if evt:
                evt.set()
        elif cmd in ("403", "405", "470", "471", "473", "474", "475", "476", "477") and len(args) >= 2:
            chan_raw = args[1]
            chan = chan_raw.lower()
            raw_reason = sanitize_irc_text(trailing or " ".join(args[2:]), max_len=300)
            block_kind = CHANNEL_BLOCK_KINDS.get(cmd)
            if block_kind and cmd in ("471", "473", "474", "475", "477"):
                block = self._record_channel_block(
                    kind=block_kind,
                    channel=chan_raw,
                    reason=raw_reason,
                    actor=sender or self._server_host or "server",
                    severity="error",
                )
                detail = block["message"]
            else:
                detail = f"Cannot join {chan_raw} ({cmd}): {raw_reason}"
            self._join_errors[chan] = detail
            self._log("error", detail)
            evt = self._names_events.get(chan)
            if evt:
                evt.set()
        elif cmd in ("404", "439"):
            raw_reason = sanitize_irc_text(trailing or " ".join(args), max_len=300)
            detail = f"IRC error ({cmd}): {raw_reason}"
            self._log("error", detail)
            advice = parse_throttle_backoff(raw_reason, numeric=cmd, sender=sender)
            if advice is not None:
                self._record_throttle(advice, sender or self._server_host or "server", emit_log=False)
            self._emit(
                "channel_notice",
                {
                    "category": "alert",
                    "sender": sanitize_irc_text(sender, max_len=64) or self._server_host or "server",
                    "channel": args[1] if len(args) >= 2 and args[1].startswith("#") else self._last_active_channel,
                    "text": detail,
                    "ts": time.time(),
                    "severity": "warn",
                    "unread": True,
                },
            )
            if advice is not None and advice.is_hard_block:
                self._emit(
                    "channel_alert",
                    {
                        "kind": f"irc_{cmd}",
                        "channel": args[1] if len(args) >= 2 and args[1].startswith("#") else self._last_active_channel,
                        "actor": sanitize_irc_text(sender, max_len=64) or self._server_host or "server",
                        "reason": raw_reason,
                        "message": detail,
                        "severity": "warn",
                        "ts": time.time(),
                    },
                )
            for cb in list(self._notice_callbacks):
                try:
                    cb(sender or "server", detail, True)
                except TypeError:
                    try:
                        cb(sender or "server", detail)
                    except Exception:
                        pass
                except Exception:
                    pass
        elif cmd in ("NOTICE", "PRIVMSG"):
            target = args[0] if args else ""
            if trailing.startswith("\x01") and trailing.endswith("\x01"):
                if cmd == "PRIVMSG":
                    ctcp = trailing[1:-1]
                    await self._handle_ctcp(sender, ctcp)
            else:
                clean_msg = _strip_mirc_formatting(trailing)
                is_private = target.lower() == self.current_nick.lower()
                if self._nickserv_evt is not None and not self._nickserv_evt.is_set():
                    ns_res = parse_nickserv_reply(sender, clean_msg, self._nickserv_service)
                    if ns_res is not None:
                        self._nickserv_result = ns_res
                        self._nickserv_evt.set()

                cfg = self._config_getter()
                ctx_chan = target if target.startswith("#") else self._last_active_channel
                notice_obj = classify_irc_message(
                    cmd,
                    sender,
                    target,
                    trailing,
                    channel=ctx_chan if target.startswith("#") else "",
                    own_nick=self.current_nick,
                    channel_ops=self.roster.ops_for(ctx_chan),
                    server_host=self._server_host,
                    search_prefix=str(cfg.get("search_prefix", "@search")),
                )
                if notice_obj is not None:
                    self._emit("channel_notice", notice_obj.to_dict())
                    if notice_obj.category == "op" and notice_obj.severity == "warn":
                        self._emit(
                            "channel_alert",
                            {
                                "kind": "op_warning",
                                "channel": notice_obj.channel or ctx_chan,
                                "actor": notice_obj.sender,
                                "reason": notice_obj.text,
                                "message": f"Channel Op [{notice_obj.sender}]: {notice_obj.text}",
                                "severity": "warn",
                                "ts": notice_obj.ts,
                            },
                        )

                if is_private or (notice_obj and notice_obj.category in ("op", "service", "bot")):
                    advice = parse_throttle_backoff(clean_msg, sender=sender)
                    if advice is not None:
                        self._record_throttle(advice, sender or self._server_host or "server")

                # Surface private notices / bot messages cleanly to search/download waiters
                if is_private or cmd == "NOTICE":
                    if sender and clean_msg:
                        self._log("notice", f"[{sender}] {clean_msg}")
                        for cb in list(self._notice_callbacks):
                            try:
                                cb(sender, clean_msg, is_private)
                            except TypeError:
                                try:
                                    cb(sender, clean_msg)
                                except Exception:
                                    pass
                            except Exception:
                                pass
        elif cmd.isdigit() and 400 <= int(cmd) < 600 and cmd not in ("422", "433"):
            detail = f"IRC error ({cmd}): {sanitize_irc_text(trailing or ' '.join(args), max_len=300)}"
            self._log("error", detail)
            for cb in list(self._notice_callbacks):
                try:
                    cb(sender or "server", detail, True)
                except TypeError:
                    try:
                        cb(sender or "server", detail)
                    except Exception:
                        pass
                except Exception:
                    pass

    async def _handle_ctcp(self, sender: str, ctcp: str) -> None:
        upper = ctcp.upper()
        if upper == "VERSION" or upper == "PING" or upper.startswith("PING "):
            now = time.monotonic()
            if (now - self._last_ctcp_reply) < _CTCP_MIN_INTERVAL:
                return
            self._last_ctcp_reply = now
            safe_sender = re.sub(r"[\s\r\n\x00]+", "", sender or "")
            if not safe_sender:
                return
            if upper == "VERSION":
                cfg = self._config_getter()
                if bool(cfg.get("honest_ctcp_version", False)):
                    ver = "IRC Book Fetcher"
                else:
                    ver = self.identity.ctcp_version
                await self._send_raw(f"NOTICE {safe_sender} :\x01VERSION {ver}\x01")
            else:
                # Sanitize & truncate PING payload to avoid reflection abuse
                payload = re.sub(r"[^\x20-\x7e]", "", ctcp[4:].strip())[:32]
                await self._send_raw(f"NOTICE {safe_sender} :\x01PING {payload}\x01")
            return
        if re.match(r"^DCC\s+SEND\b", ctcp, re.IGNORECASE):
            offer = parse_dcc_send(ctcp, sender=sender)
            if offer is None:
                self._log("warn", f"Ignored unparseable DCC offer from {sender}: {ctcp}")
                return
            self._log(
                "info",
                f"DCC offer from {sender}: {offer.filename} "
                f"({offer.size:,} B, {offer.ip}:{offer.port}{' [REVERSE]' if offer.is_reverse else ''})",
            )
            await self._dcc_queue.put(offer)

    async def wait_for_dcc_offer(
        self,
        timeout: float,
        *,
        sender_filter: Optional[str] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> DccOffer:
        """Wait for the next incoming DCC offer within timeout."""
        deadline = time.monotonic() + timeout
        want_sender = sender_filter.lower() if sender_filter else None
        skipped: List[DccOffer] = []
        try:
            while True:
                if cancel_event and cancel_event.is_set():
                    raise asyncio.CancelledError("Cancelled by user.")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("Timed out waiting for DCC offer from bot.")
                wait_slice = min(remaining, 0.5)
                try:
                    offer = await asyncio.wait_for(self._dcc_queue.get(), timeout=wait_slice)
                except asyncio.TimeoutError:
                    continue
                if want_sender and offer.sender.lower() != want_sender:
                    # Keep unmatched offers buffered in case another request cares
                    skipped.append(offer)
                    continue
                return offer
        finally:
            for item in skipped:
                self._dcc_queue.put_nowait(item)

    async def receive_dcc(
        self,
        offer: DccOffer,
        bind_ip: Optional[str],
        *,
        dest_path: Optional[Path] = None,
        stall_timeout: float = 30.0,
        max_bytes: int = _MAX_BOOK_DCC_BYTES,
        progress_cb: Optional[Callable[[int, int, float], None]] = None,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> bytes | Path:
        """Accept a Standard (Active) DCC SEND by connecting outbound via bind_ip (or OS default if None)."""
        if offer.is_reverse or offer.port == 0:
            raise DccError(
                "Bot requested Reverse/Passive DCC which requires port forwarding — "
                "not supported behind non-port-forwarded VPNs; try another bot copy."
            )
        if offer.port < 1 or offer.port > 65535:
            raise DccError(f"Rejected invalid DCC port {offer.port}.")
        if max_bytes > 0 and offer.size > max_bytes:
            raise DccError(
                f"Rejected oversized DCC transfer ({offer.size:,} B exceeds limit of {max_bytes:,} B)."
            )

        if not self._allow_loopback_for_tests and _is_disallowed_dcc_ip(offer.ip):
            raise DccError(f"Rejected non-public DCC address {offer.ip}.")

        conn_kwargs: Dict[str, Any] = {
            "host": offer.ip,
            "port": offer.port,
            "family": socket.AF_INET,
        }
        if bind_ip:
            conn_kwargs["local_addr"] = (bind_ip, 0)

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(**conn_kwargs),
            timeout=20,
        )

        received = 0
        started = time.monotonic()
        last_data_at = started
        last_emit = 0.0
        chunks: List[bytes] = []
        fh = None

        try:
            if dest_path is not None:
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                fh = dest_path.open("wb")

            while True:
                if cancel_event and cancel_event.is_set():
                    raise asyncio.CancelledError("Download cancelled.")
                if offer.size > 0 and received >= offer.size:
                    break
                remaining_stall = stall_timeout - (time.monotonic() - last_data_at)
                if remaining_stall <= 0:
                    raise DccError(f"Transfer stalled (no data for {int(stall_timeout)}s).")
                to_read = min(65536, offer.size - received) if offer.size > 0 else 65536
                try:
                    data = await asyncio.wait_for(reader.read(to_read), timeout=min(0.5, remaining_stall))
                except asyncio.TimeoutError:
                    continue
                if not data:
                    break
                last_data_at = time.monotonic()
                if fh is not None:
                    fh.write(data)
                else:
                    chunks.append(data)
                received += len(data)
                if max_bytes > 0 and received > max_bytes:
                    raise DccError(
                        f"Aborted DCC transfer: exceeded maximum allowed size ({max_bytes:,} B)."
                    )

                # Standard 4-byte big-endian cumulative ACK
                writer.write(struct.pack("!I", received & 0xFFFFFFFF))
                try:
                    await asyncio.wait_for(writer.drain(), timeout=min(5.0, max(0.5, remaining_stall)))
                except asyncio.TimeoutError as exc:
                    raise DccError("Transfer stalled while sending ACK.") from exc
                except (ConnectionResetError, BrokenPipeError, OSError):
                    if offer.size > 0 and received >= offer.size:
                        break
                    raise

                now = time.monotonic()
                if progress_cb and (now - last_emit >= 0.25 or (offer.size and received >= offer.size)):
                    elapsed = max(now - started, 0.001)
                    progress_cb(received, offer.size, received / elapsed)
                    last_emit = now
        finally:
            if fh is not None:
                fh.close()
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except Exception:
                pass

        if received == 0:
            raise DccError("Transfer completed with 0 bytes.")
        if offer.size > 0 and received < offer.size:
            raise DccError(f"Transfer truncated ({received:,} / {offer.size:,} bytes).")

        if dest_path is not None:
            return dest_path
        return b"".join(chunks)


class BookFetcherEngine:
    """High-level orchestrator for one-click search and sequential downloading."""

    def __init__(
        self,
        store: CatalogStore,
        config_getter: Callable[[], dict],
        emit: EventCallback,
        *,
        allow_loopback_for_tests: bool = False,
        local_ip_override: Optional[str] = None,
    ) -> None:
        self.store = store
        self._config_getter = config_getter
        self._emit = emit
        self.irc = IrcDccClient(
            config_getter=config_getter,
            emit=emit,
            allow_loopback_for_tests=allow_loopback_for_tests,
            local_ip_override=local_ip_override,
        )

        self.search_state: Dict[str, Any] = {
            "active": False,
            "stage": "idle",
            "query": "",
            "search_id": None,
            "result_count": 0,
            "error": None,
            "notice": None,
        }
        self._search_lock = asyncio.Lock()
        self._io_lock = asyncio.Lock()
        self._search_cancel_event: Optional[asyncio.Event] = None
        self._queue_task: Optional[asyncio.Task] = None
        self._queue_event: Optional[asyncio.Event] = None
        self._current_download_id: Optional[int] = None
        self._current_cancel_event: Optional[asyncio.Event] = None
        self._cooldown_remaining: int = 0
        self._pending_download_ids: List[int] = []
        self._download_fallbacks: Dict[int, List[dict]] = {}
        self.irc.add_block_callback(self._on_channel_blocked)

    def _on_channel_blocked(self, block: dict) -> None:
        """Stop in-flight activity on a KICK/BAN channel so we never auto-rejoin."""
        blocked_chan = str(block.get("channel") or "").lower()
        if not blocked_chan:
            return
        cfg_chan = _sanitize_channel(str(self._config_getter().get("channel") or "#ebooks")).lower()
        if self._search_cancel_event is not None and blocked_chan == cfg_chan:
            self._search_cancel_event.set()
        if self._current_download_id is not None and self._current_cancel_event is not None:
            cur = self.store.get_download(self._current_download_id)
            if cur and _sanitize_channel(str(cur.get("channel") or cfg_chan)).lower() == blocked_chan:
                self._current_cancel_event.set()
        # Cancel pending queued downloads targeting the blocked channel so the queue doesn't hammer JOIN
        remaining_ids: List[int] = []
        changed = False
        for did in self._pending_download_ids:
            row = self.store.get_download(did)
            row_chan = _sanitize_channel(str((row or {}).get("channel") or cfg_chan)).lower()
            if row and row_chan == blocked_chan:
                self._download_fallbacks.pop(did, None)
                self.store.update_download(did, status="failed", error=str(block.get("message") or "Channel access blocked."))
                changed = True
            else:
                remaining_ids.append(did)
        self._pending_download_ids = remaining_ids
        if changed:
            self._emit("downloads_updated", {"downloads": self.store.list_downloads(), "cooldown_remaining": self._cooldown_remaining})

    def clear_channel_block(self, channel: Optional[str] = None) -> None:
        self.irc.clear_channel_block(channel)

    def cancel_search(self) -> None:
        if self._search_cancel_event is not None:
            self._search_cancel_event.set()

    def cancel_active_transfer(self) -> None:
        """Cancel any in-flight search or download (e.g. when VPN drops)."""
        self.cancel_search()
        if self._current_cancel_event is not None:
            self._current_cancel_event.set()

    async def shutdown(self) -> None:
        """Cancel background queue/search tasks cleanly and disconnect IRC."""
        self.cancel_search()
        if self._current_cancel_event is not None:
            self._current_cancel_event.set()
        self._pending_download_ids.clear()
        self._download_fallbacks.clear()
        if self._queue_task is not None and not self._queue_task.done():
            self._queue_task.cancel()
            try:
                await asyncio.wait_for(self._queue_task, timeout=1.5)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
        self._queue_task = None
        await self.irc.disconnect()

    def _set_search_state(self, **kwargs: Any) -> None:
        self.search_state.update(kwargs)
        self._emit("search_state", dict(self.search_state))

    async def run_search(self, query: str) -> dict:
        query = (query or "").strip()
        if not query:
            raise ValueError("Search query cannot be empty.")

        async with self._search_lock:
            cfg = self._config_getter()
            channel = str(cfg.get("channel", "#ebooks")).strip()
            search_prefix = str(cfg.get("search_prefix", "@search")).strip()
            search_timeout = float(cfg.get("search_timeout_seconds", 90))
            stall_timeout = float(cfg.get("transfer_stall_timeout_seconds", 30))

            search_id = self.store.create_search(query=query, channel=channel, status="running")
            cancel_evt = asyncio.Event()
            self._search_cancel_event = cancel_evt
            bot_replied = False
            no_results_msg: Optional[str] = None
            no_results_evt = asyncio.Event()
            started_at = time.time()

            self._set_search_state(
                active=True,
                stage="vpn_check",
                query=query,
                search_id=search_id,
                result_count=0,
                error=None,
                notice=None,
                started_at=started_at,
            )

            _no_match_phrases = (
                "no matches",
                "no results",
                "0 matches",
                "0 results",
                "nothing found",
                "sorry, no",
                "did not match",
            )
            _no_match_re = re.compile(
                r"\b(?:" + "|".join(re.escape(p) for p in _no_match_phrases) + r")\b",
                re.IGNORECASE,
            )
            _positive_match_re = re.compile(r"\b(?:returned|found)\s+[1-9]\d*\s+(?:match|result)", re.IGNORECASE)
            _quoted_query_re = re.compile(r'\bfor\s+(?:"[^"]*"|\'[^\']*\')', re.IGNORECASE)

            def on_notice(sender: str, msg: str, is_private: bool = True) -> None:
                nonlocal bot_replied, no_results_msg
                s_low = (sender or "").lower()
                is_bot = s_low not in ("chanserv", "nickserv", "operserv", "x", "server", "") and "." not in s_low
                if is_bot and is_private:
                    bot_replied = True
                if is_private or s_low.startswith("search"):
                    self._set_search_state(notice=f"[{sender}] {msg}")
                if (
                    is_private
                    and s_low.startswith("search")
                    and "sending results" not in msg.lower()
                    and not _positive_match_re.search(msg)
                    and _no_match_re.search(_quoted_query_re.sub("", msg))
                ):
                    no_results_msg = f"[{sender}] {msg}"
                    no_results_evt.set()

            notice_registered = False
            throttle_registered = False
            search_throttled = False

            def on_throttle(advice: ThrottleAdvice, sender: str) -> None:
                nonlocal search_throttled
                if advice.scope in ("search", "server", "channel"):
                    search_throttled = True
                    self._set_search_state(
                        notice=f"Paused ({advice.delay_seconds}s backoff) — [{sender}] {advice.reason}"
                    )

            try:
                async with self._io_lock:
                    if cancel_evt.is_set():
                        raise asyncio.CancelledError("Search cancelled by user.")
                    # Respect active server/bot throttle backoff politely before sending
                    rem_backoff, backoff_reason = self.irc.get_throttle_remaining()
                    if rem_backoff > 0.5:
                        wait_s = int(round(rem_backoff))
                        self._set_search_state(
                            stage="backoff",
                            notice=f"Waiting {wait_s}s (respecting rate limit: {backoff_reason})",
                        )
                        for sec in range(wait_s, 0, -1):
                            if cancel_evt.is_set():
                                raise asyncio.CancelledError("Search cancelled by user.")
                            self._set_search_state(
                                stage="backoff",
                                notice=f"Waiting {sec}s (respecting rate limit: {backoff_reason})",
                            )
                            await asyncio.sleep(1.0)

                    # 1. VPN check + connect + join
                    self._set_search_state(stage="connecting")
                    bind_ip = await self.irc.ensure_connected(channel)

                    # 2. Register notice & throttle handlers inside _io_lock right before @search (no stale notices)
                    self.irc.drain_dcc_queue()
                    self.irc.add_notice_callback(on_notice)
                    notice_registered = True
                    self.irc.add_throttle_callback(on_throttle)
                    throttle_registered = True
                    self._set_search_state(stage="searching")
                    await self.irc.send_privmsg(channel, f"{search_prefix} {query}")
                    self._emit("log", {"level": "info", "message": f"Sent {search_prefix} {query} to {channel}", "ts": time.time()})

                    # 3. Wait for DCC search list archive (with smart 1x retry & skip 0-entry non-Search bots)
                    deadline = time.monotonic() + search_timeout
                    retried = False
                    retry_at = time.monotonic() + 25.0
                    auto_retry = bool(cfg.get("auto_retry_search", True))
                    can_retry = auto_retry and (not self.irc._allow_loopback_for_tests) and search_timeout >= 40
                    parsed: List[dict] = []

                    while True:
                        offer = None
                        while offer is None:
                            if cancel_evt.is_set():
                                raise asyncio.CancelledError("Search cancelled by user.")
                            if no_results_evt.is_set():
                                self.store.update_search_status(search_id, "done", result_count=0, error=None)
                                self._set_search_state(
                                    active=False,
                                    stage="done",
                                    result_count=0,
                                    error=None,
                                    notice=no_results_msg or "No results found.",
                                )
                                self._emit("search_complete", {"search_id": search_id, "query": query, "count": 0})
                                return {"search_id": search_id, "query": query, "entries": []}
                            if can_retry and not retried and not bot_replied and not search_throttled and time.monotonic() >= retry_at:
                                retried = True
                                self._set_search_state(notice="No bot response after 25s — retrying search once…")
                                self._emit("log", {"level": "info", "message": f"Retrying {search_prefix} {query} on {channel}", "ts": time.time()})
                                await self.irc.send_privmsg(channel, f"{search_prefix} {query}")

                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise asyncio.TimeoutError("Timed out waiting for DCC offer from bot.")
                            t_offer = asyncio.create_task(
                                self.irc.wait_for_dcc_offer(timeout=min(remaining, 1.0), cancel_event=cancel_evt)
                            )
                            t_no_res = asyncio.create_task(no_results_evt.wait())
                            t_cancel = asyncio.create_task(cancel_evt.wait())
                            done, pending = await asyncio.wait(
                                {t_offer, t_no_res, t_cancel},
                                return_when=asyncio.FIRST_COMPLETED,
                            )
                            for p in pending:
                                p.cancel()
                            await asyncio.gather(*pending, return_exceptions=True)
                            if t_cancel in done or cancel_evt.is_set():
                                raise asyncio.CancelledError("Search cancelled by user.")
                            if t_no_res in done or no_results_evt.is_set():
                                continue
                            try:
                                candidate = t_offer.result()
                            except asyncio.TimeoutError:
                                continue
                            if not candidate.filename.lower().endswith((".zip", ".txt")):
                                self._emit(
                                    "log",
                                    {
                                        "level": "warn",
                                        "message": f"Ignored non-list DCC offer during search from {candidate.sender}: {candidate.filename}",
                                        "ts": time.time(),
                                    },
                                )
                                continue
                            offer = candidate

                        # 4. Download archive into memory (bounded to 25 MB)
                        self._set_search_state(stage="receiving_list")
                        bind_ip = self.irc._resolve_bind_ip()
                        payload = await self.irc.receive_dcc(
                            offer,
                            bind_ip=bind_ip,
                            stall_timeout=stall_timeout,
                            max_bytes=_MAX_SEARCH_DCC_BYTES,
                            cancel_event=cancel_evt,
                        )
                        assert isinstance(payload, bytes)

                        # 5. Extract & parse off the event loop
                        self._set_search_state(stage="parsing")
                        text = await asyncio.to_thread(extract_text_from_archive, payload, offer.filename)
                        parsed = [
                            e.to_dict()
                            for e in await asyncio.to_thread(parse_search_results, text, channel)
                        ]

                        # If a non-Search bot (e.g. Oatmeal on #bookz) sent a 0-entry file first, keep waiting
                        is_search_bot = (offer.sender or "").lower().startswith("search")
                        if not parsed and not is_search_bot and time.monotonic() < deadline - 2.0:
                            self._emit(
                                "log",
                                {
                                    "level": "info",
                                    "message": f"Ignored 0-entry DCC from {offer.sender} — waiting for Search bot…",
                                    "ts": time.time(),
                                },
                            )
                            self._set_search_state(
                                stage="searching",
                                notice=f"Ignored empty list from {offer.sender} — waiting for Search bot…",
                            )
                            continue
                        break

                saved = self.store.save_search_entries(search_id, parsed)
                self.store.prune_old_searches(30)

                self._set_search_state(
                    active=False,
                    stage="done",
                    result_count=len(saved),
                    error=None,
                )
                self._emit("search_complete", {"search_id": search_id, "query": query, "count": len(saved)})
                return {"search_id": search_id, "query": query, "entries": saved}
            except asyncio.CancelledError:
                self.store.update_search_status(search_id, "failed", error="Cancelled by user.")
                self._set_search_state(active=False, stage="idle", error=None, notice="Search cancelled.")
                return {"search_id": search_id, "query": query, "entries": []}
            except VpnGateError as exc:
                self.store.update_search_status(search_id, "failed", error=str(exc))
                self._set_search_state(active=False, stage="error", error=str(exc))
                raise
            except Exception as exc:
                self.store.update_search_status(search_id, "failed", error=str(exc))
                self._set_search_state(active=False, stage="error", error=str(exc))
                raise
            finally:
                self._search_cancel_event = None
                if notice_registered:
                    self.irc.remove_notice_callback(on_notice)
                if throttle_registered:
                    self.irc.remove_throttle_callback(on_throttle)

    def enqueue_downloads(self, items: List[dict]) -> List[dict]:
        created: List[dict] = []
        for item in items:
            if not item.get("raw_trigger") or not item.get("bot"):
                continue
            row = self.store.create_download(item)
            raw_alts = item.get("alt_entries")
            if isinstance(raw_alts, list) and raw_alts:
                cleaned_alts = [
                    {
                        "raw_trigger": a["raw_trigger"],
                        "bot": a["bot"],
                        "filename": a.get("filename") or item["filename"],
                        "size_bytes": int(a.get("size_bytes") or 0),
                    }
                    for a in raw_alts
                    if isinstance(a, dict) and a.get("raw_trigger") and a.get("bot")
                ]
                if cleaned_alts:
                    self._download_fallbacks[row["id"]] = cleaned_alts
            created.append(row)
            self._pending_download_ids.append(row["id"])
        self._emit("downloads_updated", {"downloads": self.store.list_downloads(), "cooldown_remaining": self._cooldown_remaining})
        self._ensure_queue_worker()
        if self._queue_event is not None:
            self._queue_event.set()
        return created

    def cancel_download(self, download_id: int) -> bool:
        if download_id in self._pending_download_ids:
            self._pending_download_ids.remove(download_id)
            self._download_fallbacks.pop(download_id, None)
            self.store.update_download(download_id, status="cancelled", error="Cancelled by user.")
            self._emit("downloads_updated", {"downloads": self.store.list_downloads(), "cooldown_remaining": self._cooldown_remaining})
            return True
        if self._current_download_id == download_id and self._current_cancel_event is not None:
            self._download_fallbacks.pop(download_id, None)
            self._current_cancel_event.set()
            return True
        return False

    def clear_finished(self) -> int:
        count = self.store.clear_finished_downloads()
        self._emit("downloads_updated", {"downloads": self.store.list_downloads(), "cooldown_remaining": self._cooldown_remaining})
        return count

    def _ensure_queue_worker(self) -> None:
        if self._queue_event is None:
            self._queue_event = asyncio.Event()
        if self._queue_task is None or self._queue_task.done():
            self._queue_task = asyncio.create_task(self._download_loop())

    async def _download_loop(self) -> None:
        if self._queue_event is None:
            self._queue_event = asyncio.Event()
        while True:
            if not self._pending_download_ids:
                self._queue_event.clear()
                await self._queue_event.wait()
                continue

            download_id = self._pending_download_ids.pop(0)
            row = self.store.get_download(download_id)
            if not row or row["status"] == "cancelled":
                continue

            await self._process_single_download(row)

            # Polite cooldown (and any active rate-limit backoff) between consecutive bot requests
            if self._pending_download_ids:
                cfg = self._config_getter()
                cooldown = max(0, int(cfg.get("cooldown_seconds", 10)))
                rem_backoff, backoff_reason = self.irc.get_throttle_remaining()
                effective_wait = max(cooldown, int(round(rem_backoff)))
                tick_reason = backoff_reason if rem_backoff > cooldown else ""
                for rem in range(effective_wait, 0, -1):
                    if not self._pending_download_ids:
                        break
                    self._cooldown_remaining = rem
                    self._emit("cooldown_tick", {"cooldown_remaining": rem, "reason": tick_reason})
                    await asyncio.sleep(1)
                self._cooldown_remaining = 0
                self._emit("cooldown_tick", {"cooldown_remaining": 0, "reason": ""})

    async def _process_single_download(self, row: dict) -> None:
        download_id = row["id"]
        cfg = self._config_getter()
        channel = str(row.get("channel") or cfg.get("channel") or "#ebooks").strip()
        dl_dir_raw = str(cfg.get("download_dir") or "").strip() or str(Path.home() / "Downloads" / "Books")
        download_dir = Path(dl_dir_raw)
        queue_wait_timeout = float(cfg.get("queue_wait_timeout_seconds", 180))
        stall_timeout = float(cfg.get("transfer_stall_timeout_seconds", 30))
        auto_extract = bool(cfg.get("auto_extract_book_zips", True))
        auto_fallback = bool(cfg.get("auto_fallback_alt_bots", True))
        clean_names = bool(cfg.get("clean_saved_filenames", False))
        org_author = bool(cfg.get("organize_by_author", False))
        track_history = bool(cfg.get("track_download_history", True))

        alt_list = self._download_fallbacks.pop(download_id, [])
        if not alt_list and row.get("alt_entries_json"):
            try:
                decoded = json.loads(str(row["alt_entries_json"]))
                if isinstance(decoded, list):
                    alt_list = [
                        {
                            "raw_trigger": a["raw_trigger"],
                            "bot": a["bot"],
                            "filename": a.get("filename") or row["filename"],
                            "size_bytes": int(a.get("size_bytes") or 0),
                        }
                        for a in decoded
                        if isinstance(a, dict) and a.get("raw_trigger") and a.get("bot")
                    ]
            except Exception:
                alt_list = []
        attempts: List[dict] = [
            {
                "bot": row["bot"],
                "raw_trigger": row["raw_trigger"],
                "filename": row["filename"],
                "size_bytes": int(row.get("total_bytes") or 0),
            }
        ]
        if auto_fallback and alt_list:
            attempts.extend(alt_list)

        cancel_evt = asyncio.Event()
        self._current_download_id = download_id
        self._current_cancel_event = cancel_evt
        active_bot = attempts[0]["bot"]

        def on_notice(sender: str, msg: str, _is_private: bool = True) -> None:
            if sender.lower() == active_bot.lower() or active_bot.lower() in msg.lower():
                self.store.update_download(download_id, notice=f"[{sender}] {msg}")
                self._emit(
                    "downloads_updated",
                    {"downloads": self.store.list_downloads(), "cooldown_remaining": self._cooldown_remaining},
                )

        self.irc.add_notice_callback(on_notice)
        prev_bot = ""
        last_err = ""
        try:
            for idx, attempt in enumerate(attempts):
                active_bot = attempt["bot"]
                part_path: Optional[Path] = None
                try:
                    if idx > 0:
                        if cancel_evt.is_set():
                            raise asyncio.CancelledError("Download cancelled.")
                        self.store.update_download(
                            download_id,
                            bot=attempt["bot"],
                            raw_trigger=attempt["raw_trigger"],
                            filename=attempt["filename"],
                            status="requesting",
                            progress_bytes=0,
                            total_bytes=int(attempt.get("size_bytes") or 0),
                            error=None,
                            notice=f"Fallback {idx}/{len(attempts) - 1}: trying {attempt['bot']}…",
                        )
                        self._emit(
                            "downloads_updated",
                            {"downloads": self.store.list_downloads(), "cooldown_remaining": 0},
                        )
                        self._emit(
                            "log",
                            {
                                "level": "warn",
                                "message": (
                                    f"Bot {prev_bot} failed ({last_err}); falling back to "
                                    f"{attempt['bot']} ({idx}/{len(attempts) - 1})..."
                                ),
                                "ts": time.time(),
                            },
                        )
                        pause = 0.0 if self.irc._allow_loopback_for_tests else 3.0
                        if pause > 0:
                            waited = 0.0
                            while waited < pause:
                                if cancel_evt.is_set():
                                    raise asyncio.CancelledError("Download cancelled.")
                                await asyncio.sleep(min(0.25, pause - waited))
                                waited += 0.25

                    async with self._io_lock:
                        if cancel_evt.is_set():
                            raise asyncio.CancelledError("Download cancelled.")
                        self.store.update_download(download_id, status="requesting", error=None)
                        self._emit(
                            "downloads_updated",
                            {"downloads": self.store.list_downloads(), "cooldown_remaining": 0},
                        )

                        bind_ip = await self.irc.ensure_connected(channel)
                        rem_backoff, backoff_reason = self.irc.get_throttle_remaining()
                        if rem_backoff > 0.5:
                            wait_s = int(round(rem_backoff))
                            for sec in range(wait_s, 0, -1):
                                if cancel_evt.is_set():
                                    raise asyncio.CancelledError("Download cancelled.")
                                self._cooldown_remaining = sec
                                self._emit("cooldown_tick", {"cooldown_remaining": sec, "reason": backoff_reason})
                                await asyncio.sleep(1.0)
                            self._cooldown_remaining = 0
                            self._emit("cooldown_tick", {"cooldown_remaining": 0, "reason": ""})
                        self.irc.drain_dcc_queue()
                        await self.irc.send_privmsg(channel, attempt["raw_trigger"])
                        self.store.update_download(download_id, status="waiting_bot")
                        self._emit(
                            "downloads_updated",
                            {"downloads": self.store.list_downloads(), "cooldown_remaining": 0},
                        )

                        dl_deadline = time.monotonic() + queue_wait_timeout
                        offer = None
                        while offer is None:
                            rem = dl_deadline - time.monotonic()
                            if rem <= 0:
                                raise asyncio.TimeoutError("Timed out waiting for DCC offer from bot.")
                            candidate = await self.irc.wait_for_dcc_offer(
                                timeout=rem,
                                sender_filter=None,  # some bots serve via a helper nick
                                cancel_event=cancel_evt,
                            )
                            snd_low = (candidate.sender or "").lower()
                            fn_low = (candidate.filename or "").lower()
                            if snd_low.startswith("search") or "results_for" in fn_low:
                                self._emit(
                                    "log",
                                    {
                                        "level": "warn",
                                        "message": f"Ignored stray search-list DCC from {candidate.sender}: {candidate.filename}",
                                        "ts": time.time(),
                                    },
                                )
                                continue
                            offer = candidate

                        _reject_dangerous_extension(offer.filename or attempt["filename"])
                        target_dir = _resolve_output_dir(download_dir, str(row.get("author") or ""), org_author)
                        target_dir.mkdir(parents=True, exist_ok=True)
                        final_path = unique_dest_path(target_dir, offer.filename or attempt["filename"])
                        if final_path.resolve().parent != target_dir.resolve():
                            raise DccError("Rejected unsafe destination path from bot filename.")
                        part_path = final_path.with_name(final_path.name + ".part")
                        # Fresh VPN check immediately before opening outbound DCC socket
                        bind_ip = self.irc._resolve_bind_ip()

                        self.store.update_download(
                            download_id,
                            status="downloading",
                            total_bytes=offer.size,
                            progress_bytes=0,
                        )
                        self._emit(
                            "downloads_updated",
                            {"downloads": self.store.list_downloads(), "cooldown_remaining": 0},
                        )

                        def on_progress(received: int, total: int, bps: float) -> None:
                            self.store.update_download_progress(
                                download_id,
                                received,
                                total or received,
                            )
                            self._emit(
                                "download_progress",
                                {
                                    "id": download_id,
                                    "progress_bytes": received,
                                    "total_bytes": total,
                                    "speed_bps": int(bps),
                                },
                            )

                        await self.irc.receive_dcc(
                            offer,
                            bind_ip=bind_ip,
                            dest_path=part_path,
                            stall_timeout=stall_timeout,
                            max_bytes=_MAX_BOOK_DCC_BYTES,
                            progress_cb=on_progress,
                            cancel_event=cancel_evt,
                        )

                        _verify_file_header(part_path, final_path.suffix)
                        part_path.replace(final_path)
                        part_path = None

                        if final_path.suffix.lower() == ".zip":
                            if auto_extract:
                                final_path = await asyncio.to_thread(_maybe_extract_single_book_zip, final_path, target_dir)
                            else:
                                await asyncio.to_thread(_validate_book_zip_safety, final_path)

                        if clean_names and row.get("title"):
                            desired_name = _build_clean_filename(
                                str(row["title"]),
                                str(row.get("author") or ""),
                                final_path.suffix,
                            )
                            if desired_name.lower() != final_path.name.lower():
                                desired = unique_dest_path(target_dir, desired_name)
                                if desired.resolve().parent == target_dir.resolve():
                                    final_path.replace(desired)
                                    final_path = desired

                        final_size = final_path.stat().st_size
                        self.store.update_download(
                            download_id,
                            status="done",
                            progress_bytes=final_size,
                            total_bytes=final_size,
                            output_path=str(final_path),
                            error=None,
                        )
                        if track_history:
                            self.store.record_download_history(
                                _make_dedupe_key(
                                    str(row.get("author") or ""),
                                    str(row.get("title") or ""),
                                    str(row.get("format") or "OTHER"),
                                ),
                                str(row.get("title") or ""),
                                str(row.get("author") or ""),
                                str(row.get("format") or "OTHER"),
                                final_path.name,
                            )
                        self._emit("log", {"level": "info", "message": f"Saved {final_path.name}", "ts": time.time()})
                        return
                except asyncio.CancelledError:
                    if part_path and part_path.exists():
                        part_path.unlink(missing_ok=True)
                    self.store.update_download(download_id, status="cancelled", error="Cancelled by user.")
                    return
                except (VpnGateError, ChannelBlockedError) as exc:
                    if part_path and part_path.exists():
                        part_path.unlink(missing_ok=True)
                    self.store.update_download(download_id, status="failed", error=str(exc))
                    self._emit(
                        "log",
                        {"level": "error", "message": f"Download failed ({row['title']}): {exc}", "ts": time.time()},
                    )
                    return
                except Exception as exc:
                    if part_path and part_path.exists():
                        part_path.unlink(missing_ok=True)
                    part_path = None
                    if cancel_evt.is_set():
                        self.store.update_download(download_id, status="cancelled", error="Cancelled by user.")
                        return
                    if idx + 1 < len(attempts):
                        prev_bot = attempt["bot"]
                        last_err = str(exc)
                        continue
                    err_text = (
                        f"All {len(attempts)} bots failed. Last error ({attempt['bot']}): {exc}"
                        if len(attempts) > 1
                        else str(exc)
                    )
                    self.store.update_download(download_id, status="failed", error=err_text)
                    self._emit(
                        "log",
                        {"level": "error", "message": f"Download failed ({row['title']}): {err_text}", "ts": time.time()},
                    )
                    return
        finally:
            self.irc.remove_notice_callback(on_notice)
            self._current_download_id = None
            self._current_cancel_event = None
            self._emit(
                "downloads_updated",
                {"downloads": self.store.list_downloads(), "cooldown_remaining": self._cooldown_remaining},
            )
