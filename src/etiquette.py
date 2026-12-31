"""Good-citizen IRC etiquette helpers: sanitization, notice classification,
channel op tracking, rate-limit/throttle backoff parsing, and Windows DPAPI
credential protection for optional NickServ authentication.
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass
import html
import re
import sys
import time
from typing import Any, Dict, Optional, Sequence, Set

try:
    from ctypes import wintypes
except Exception:  # pragma: no cover
    wintypes = None  # type: ignore


# ---------------------------------------------------------------------------
# 1. IRC Text Sanitization & Credential Redaction
# ---------------------------------------------------------------------------

_BIDI_RE = re.compile(
    "[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060-\u2064\u061c\u00ad\ufeff\ufff9-\ufffb]"
)
_MIRC_RE = re.compile(
    r"\x03(?:\d{1,2}(?:,\d{1,2})?)?"
    r"|\x04(?:[0-9A-Fa-f]{6}(?:,[0-9A-Fa-f]{6})?)?"
    r"|\x02|\x0f|\x11|\x16|\x1d|\x1e|\x1f"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPACES_RE = re.compile(r"\s+")


def sanitize_irc_text(value: str, max_len: int = 1000) -> str:
    """Strip mIRC formatting, BiDi overrides, and control chars safely."""
    if not value:
        return ""
    text = _MIRC_RE.sub("", str(value))
    text = _BIDI_RE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_RE.sub("", text)
    text = _SPACES_RE.sub(" ", text).strip()
    if max_len > 0 and len(text) > max_len:
        if max_len > 3:
            text = text[: max_len - 3].rstrip() + "..."
        else:
            text = text[:max_len]
    return text


def sanitize_irc_multiline(lines: Sequence[str], max_lines: int = 40, max_len: int = 4000) -> str:
    """Sanitize a multi-line block (such as server MOTD) preserving line breaks."""
    cleaned: list[str] = []
    for raw in lines[:max_lines]:
        line = sanitize_irc_text(raw, max_len=300)
        if line:
            cleaned.append(line)
    joined = "\n".join(cleaned)
    if max_len > 3 and len(joined) > max_len:
        joined = joined[: max_len - 3].rstrip() + "..."
    return joined


def escape_irc_html(value: str, max_len: int = 1000) -> str:
    """Sanitize raw IRC text and HTML-escape it for safe UI rendering."""
    return html.escape(sanitize_irc_text(value, max_len=max_len), quote=True)


def redact_irc_command(line: str) -> str:
    """Redact credentials from outgoing IRC commands before logging."""
    if not line:
        return line
    cleaned = line.lstrip("\u200b\ufeff")
    m = re.match(r"^(\s*PASS\s+)\S.*$", cleaned, re.IGNORECASE | re.DOTALL)
    if m:
        return f"{m.group(1)}[REDACTED]"
    m = re.match(r"^(\s*OPER\s+\S+\s+)\S.*$", cleaned, re.IGNORECASE | re.DOTALL)
    if m:
        return f"{m.group(1)}[REDACTED]"
    m = re.match(r"^(\s*AUTHENTICATE\s+)(\S.*)$", cleaned, re.IGNORECASE | re.DOTALL)
    if m:
        payload = m.group(2).strip()
        if payload.upper() not in {"PLAIN", "EXTERNAL", "+"}:
            return f"{m.group(1)}[REDACTED]"
        return cleaned
    m = re.match(
        r"^(\s*PRIVMSG\s+\S+\s+:)(?:NS\s+)?(IDENTIFY|LOGIN|AUTH|GHOST|RECOVER|REGISTER|SET\s+PASSWORD|PASSWD)\b.*$",
        cleaned,
        re.IGNORECASE | re.DOTALL,
    )
    if m:
        return f"{m.group(1)}{m.group(2).upper()} [REDACTED]"
    m = re.match(
        r"^(\s*(?:NS|NICKSERV)\s+)(IDENTIFY|LOGIN|AUTH|GHOST|RECOVER|REGISTER|SET\s+PASSWORD|PASSWD)\b.*$",
        cleaned,
        re.IGNORECASE | re.DOTALL,
    )
    if m:
        return f"{m.group(1)}{m.group(2).upper()} [REDACTED]"
    return line


# ---------------------------------------------------------------------------
# 2. Channel Notice & Operator Roster Tracking
# ---------------------------------------------------------------------------


@dataclass
class ChannelNotice:
    category: str  # topic | motd | op | service | notice | bot | alert
    sender: str
    channel: str
    text: str
    ts: float
    severity: str = "info"  # info | warn | error
    unread: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "sender": self.sender,
            "channel": self.channel,
            "text": self.text,
            "ts": self.ts,
            "severity": self.severity,
            "unread": self.unread,
        }


SERVICE_NICKS = frozenset(
    {
        "nickserv",
        "chanserv",
        "memoserv",
        "operserv",
        "hostserv",
        "botserv",
        "global",
        "x",
        "q",
        "services",
    }
)


def is_service_sender(sender: str, server_host: str = "") -> bool:
    if not sender:
        return False
    low = sender.strip().lower()
    if low in SERVICE_NICKS:
        return True
    if "." in low:
        return True
    if server_host and low == server_host.strip().lower():
        return True
    return False


def is_routine_channel_chatter(text: str, search_prefix: str = "@search") -> bool:
    """Return True for routine user search/download triggers in channel chat."""
    clean = sanitize_irc_text(text)
    if not clean:
        return False
    if len(clean) >= 2 and clean[0] == "!" and not clean[1].isspace():
        return True
    lower = clean.lower()
    prefixes = ["@search", "@find", "@locator", "@list", "@s"]
    if search_prefix:
        sp = search_prefix.strip().lower()
        if sp and sp not in prefixes:
            prefixes.append(sp)
    for p in prefixes:
        if lower == p or lower.startswith(p + " "):
            return True
    return False


class ChannelRoster:
    """Tracks channel operators (~, &, @, %) per channel from 353 NAMES and MODE."""

    def __init__(self) -> None:
        self._ops: Dict[str, Set[str]] = {}

    def clear(self, channel: Optional[str] = None) -> None:
        if channel is None:
            self._ops.clear()
        else:
            self._ops.pop(channel.lower(), None)

    def ingest_names(self, channel: str, names_text: str) -> None:
        if not channel or not names_text:
            return
        bucket = self._ops.setdefault(channel.lower(), set())
        for token in names_text.split():
            stripped = token.lstrip("~&@%+")
            if not stripped:
                continue
            prefix_part = token[: len(token) - len(stripped)]
            if any(c in "~&@%" for c in prefix_part):
                bucket.add(stripped.lower())

    def apply_mode(self, channel: str, mode_str: str, mode_args: Sequence[str]) -> None:
        if not channel or not mode_str:
            return
        bucket = self._ops.setdefault(channel.lower(), set())
        args = list(mode_args) if mode_args else []
        idx = 0
        sign = "+"
        for ch in mode_str:
            if ch in "+-":
                sign = ch
                continue
            if ch in "ohaq":
                if idx < len(args):
                    nick = args[idx].lstrip("~&@%+").lower()
                    idx += 1
                    if nick:
                        if sign == "+":
                            bucket.add(nick)
                        else:
                            bucket.discard(nick)
                continue
            if ch in "vbeIk":
                if idx < len(args):
                    idx += 1
                continue
            if ch == "l":
                if sign == "+" and idx < len(args):
                    idx += 1
                continue

    def handle_nick_change(self, old_nick: str, new_nick: str) -> None:
        if not old_nick or not new_nick:
            return
        old_l = old_nick.lower()
        new_l = new_nick.lower()
        for bucket in self._ops.values():
            if old_l in bucket:
                bucket.discard(old_l)
                bucket.add(new_l)

    def remove_nick(self, nick: str, channel: Optional[str] = None) -> None:
        if not nick:
            return
        nick_l = nick.lower()
        if channel is not None:
            bucket = self._ops.get(channel.lower())
            if bucket is not None:
                bucket.discard(nick_l)
        else:
            for bucket in self._ops.values():
                bucket.discard(nick_l)

    def is_op(self, channel: str, nick: str) -> bool:
        if not channel or not nick:
            return False
        return nick.lower() in self._ops.get(channel.lower(), set())

    def ops_for(self, channel: str) -> Set[str]:
        if not channel:
            return set()
        return set(self._ops.get(channel.lower(), set()))


def _contains_word(text_lower: str, word: str) -> bool:
    if not word:
        return False
    return re.search(r"(?<!\w)" + re.escape(word.lower()) + r"(?!\w)", text_lower) is not None


_GENERIC_CONNECT_NOTICES = (
    "looking up your hostname",
    "checking ident",
    "found your hostname",
    "no ident response",
    "couldn't look up your hostname",
    "got ident response",
)

_ROUTINE_BOT_PROGRESS = (
    "your search has been accepted",
    "sending you your search results",
    "matches found",
    "searching for",
    "sending file",
    "dcc send",
    "your request has been queued",
    "queued in position",
    "sending results",
)

_WARN_KEYWORDS = ("warn", "rule", "stop", "flood", "kick", "ban", "throttle", "rate limit", "slow down", "too fast")
_SERVICE_WARN_KEYWORDS = ("warning", "error", "denied", "incorrect", "invalid", "failed", "not registered", "not allowed", "killed", "enforce")
_BOT_WARN_KEYWORDS = ("throttle", "warn", "blocked", "denied", "full", "offline", "error", "too fast", "slow down", "wait", "cooldown")
_BROADCAST_PHRASES = (
    "channel rules",
    "rules:",
    "guidelines",
    "announcement",
    "welcome to #",
    "do not flood",
    "search rules",
    "max searches",
    "registered nick",
    "please read the rules",
)
_ANNOUNCER_SENDER_HINTS = ("info", "rule", "guard", "lawdy", "announc", "welcome", "help", "chanserv")


def classify_irc_message(
    command: str,
    sender: str,
    target: str,
    text: str,
    *,
    channel: str = "",
    own_nick: str = "",
    channel_ops: Optional[Set[str]] = None,
    server_host: str = "",
    search_prefix: str = "@search",
    ts: Optional[float] = None,
) -> Optional[ChannelNotice]:
    """Classify an incoming IRC message for the Notices / Announcements feed."""
    clean = sanitize_irc_text(text)
    if not clean:
        return None
    cmd = (command or "").upper()
    target = (target or "").strip()
    lower = clean.lower()
    ops_lower = {n.lower() for n in channel_ops} if channel_ops else set()
    is_op = bool(sender and sender.lower() in ops_lower)
    is_svc = is_service_sender(sender, server_host)
    eff_ts = time.time() if ts is None else float(ts)
    eff_chan = target if (target and target.startswith("#")) else channel

    def make(category: str, severity: str, unread: bool, chan: str) -> ChannelNotice:
        return ChannelNotice(
            category=category,
            sender=sanitize_irc_text(sender, max_len=64) or "server",
            channel=chan,
            text=clean,
            ts=eff_ts,
            severity=severity,
            unread=unread,
        )

    if cmd in ("332", "TOPIC"):
        return make("topic", "info", True, eff_chan)
    if cmd == "372":
        return make("motd", "info", False, "")
    if cmd == "KICK":
        return make("alert", "error", True, eff_chan)
    if cmd in ("471", "473", "474", "475", "477"):
        return make("alert", "error", True, eff_chan)
    if cmd in ("404", "439", "408", "484"):
        return make("alert", "warn", True, eff_chan)

    if cmd == "NOTICE":
        if is_svc:
            if any(p in lower for p in _GENERIC_CONNECT_NOTICES):
                return make("service", "info", False, eff_chan)
            sev = "warn" if any(k in lower for k in _SERVICE_WARN_KEYWORDS) else "info"
            return make("service", sev, True, eff_chan)
        if is_op:
            sev = "warn" if any(k in lower for k in _WARN_KEYWORDS) else "info"
            return make("op", sev, True, eff_chan)
        if target.startswith("#"):
            sev = "warn" if any(k in lower for k in _WARN_KEYWORDS) else "info"
            return make("notice", sev, True, target)
        is_routine = any(p in lower for p in _ROUTINE_BOT_PROGRESS)
        if is_routine and not any(k in lower for k in ("throttle", "warn", "error", "full", "denied")):
            return make("bot", "info", False, eff_chan)
        if any(k in lower for k in _BOT_WARN_KEYWORDS):
            return make("bot", "warn", True, eff_chan)
        return make("notice", "info", True, eff_chan)

    if cmd == "PRIVMSG":
        if target.startswith("#"):
            if is_routine_channel_chatter(clean, search_prefix) and not (own_nick and _contains_word(lower, own_nick)):
                return None
            if is_op:
                sev = (
                    "warn"
                    if (own_nick and _contains_word(lower, own_nick))
                    or any(k in lower for k in _WARN_KEYWORDS)
                    else "info"
                )
                return make("op", sev, True, target)
            if is_svc:
                return make("service", "info", True, target)
            if own_nick and _contains_word(lower, own_nick):
                sev = "warn" if any(k in lower for k in _WARN_KEYWORDS) else "info"
                return make("notice", sev, True, target)
            sender_lower = (sender or "").lower()
            if any(p in lower for p in _BROADCAST_PHRASES) or any(
                k in sender_lower for k in _ANNOUNCER_SENDER_HINTS
            ):
                return make("notice", "info", True, target)
            return None
        # Private PRIVMSG
        if is_svc:
            return make("service", "info", True, "")
        if is_op:
            return make("op", "warn", True, eff_chan)
        sev = "warn" if any(k in lower for k in _WARN_KEYWORDS) else "info"
        return make("notice", sev, True, "")

    return None


# ---------------------------------------------------------------------------
# 3. Throttle & Backoff Parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThrottleAdvice:
    delay_seconds: int
    reason: str
    scope: str  # search | download | channel | server
    is_hard_block: bool = False


_DURATION_PAIR_RE = re.compile(
    r"\b(\d+)\s*(minutes?|mins?|seconds?|secs?)\b|\b(\d+)(m|s)\b"
)
_WAIT_BARE_RE = re.compile(r"\b(?:wait(?:\s+another)?|cooldown(?:\s+of)?|retry\s+in)\s+(\d+)\b")


def _clamp_delay(seconds: int) -> int:
    return max(5, min(300, int(seconds)))


def _extract_duration_seconds(text_lower: str) -> Optional[int]:
    matches = _DURATION_PAIR_RE.findall(text_lower)
    if matches:
        total = 0
        for num1, unit1, num2, unit2 in matches:
            num = int(num1 or num2)
            unit = (unit1 or unit2).lower()
            if unit.startswith("m"):
                total += num * 60
            else:
                total += num
        if total > 0:
            return _clamp_delay(total)
    m = _WAIT_BARE_RE.search(text_lower)
    if m:
        return _clamp_delay(int(m.group(1)))
    return None


def parse_throttle_backoff(
    text: str,
    *,
    numeric: Optional[str] = None,
    sender: str = "",
) -> Optional[ThrottleAdvice]:
    """Detect server/bot rate-limits or queue-full notices and extract backoff seconds."""
    clean = sanitize_irc_text(text)
    lower = clean.lower()
    extracted = _extract_duration_seconds(lower) if lower else None

    if numeric == "439":
        return ThrottleAdvice(
            delay_seconds=_clamp_delay(extracted or 30),
            reason=clean or "Target change too fast (439)",
            scope="server",
            is_hard_block=False,
        )

    if numeric == "404":
        hard_phrases = (
            "moderated",
            "banned",
            "need registered",
            "registered nick",
            "+r",
            "+m",
            "voice",
            "no external",
            "cannot send to channel",
            "cannot send to nick",
        )
        is_hard = any(p in lower for p in hard_phrases) and not any(
            p in lower for p in ("flood", "wait", "too fast", "slow")
        )
        return ThrottleAdvice(
            delay_seconds=_clamp_delay(extracted or (30 if is_hard else 20)),
            reason=clean or "Cannot send to channel (404)",
            scope="channel",
            is_hard_block=is_hard,
        )

    if not clean:
        return None

    # Ignore benign search/download progress notices like "Your search has been accepted, please wait"
    if any(
        p in lower
        for p in (
            "please wait while",
            "please wait for your search",
            "your search has been accepted",
            "sending you your search results",
            "sending your file",
            "sending file",
        )
    ) and not any(
        p in lower
        for p in ("too fast", "slow down", "flood", "rate limit", "throttl", "cooldown", "try again in")
    ):
        return None

    search_phrases = (
        "already have a search",
        "search in progress",
        "search already",
        "one search at a time",
        "wait before searching",
        "too many searches",
        "search too soon",
    )
    if any(p in lower for p in search_phrases):
        return ThrottleAdvice(
            delay_seconds=_clamp_delay(extracted or 25),
            reason=clean,
            scope="search",
            is_hard_block=False,
        )

    download_phrases = (
        "queue is full",
        "queue full",
        "max queue",
        "all send slots",
        "slots are full",
        "too many requests",
        "already queued",
        "max downloads",
        "send queue full",
        "all queues are full",
    )
    if any(p in lower for p in download_phrases):
        return ThrottleAdvice(
            delay_seconds=_clamp_delay(extracted or 45),
            reason=clean,
            scope="download",
            is_hard_block=False,
        )

    strong_throttle_phrases = (
        "too fast",
        "slow down",
        "flood",
        "rate limit",
        "throttl",
        "cooldown",
        "try again in",
        "wait another",
    )
    has_strong = any(p in lower for p in strong_throttle_phrases)
    has_wait_with_duration = extracted is not None and any(
        p in lower for p in ("wait", "try again", "cooldown", "retry", "before")
    )
    if has_strong or has_wait_with_duration:
        scope = (
            "search"
            if "search" in lower
            else "download"
            if ("queue" in lower or "download" in lower or "slot" in lower)
            else "server"
        )
        return ThrottleAdvice(
            delay_seconds=_clamp_delay(extracted or 30),
            reason=clean,
            scope=scope,
            is_hard_block=False,
        )

    return None


# ---------------------------------------------------------------------------
# 4. Channel Access Blocks & Reconnect Backoff
# ---------------------------------------------------------------------------

CHANNEL_BLOCK_KINDS: Dict[str, str] = {
    "471": "channel_full",
    "473": "invite_only",
    "474": "banned",
    "475": "bad_key",
    "477": "registered_only",
    "403": "no_such_channel",
    "405": "too_many_channels",
}


def format_channel_block(kind: str, channel: str, reason: str, actor: str = "") -> str:
    clean_reason = sanitize_irc_text(reason, max_len=300) or "no reason given"
    clean_actor = sanitize_irc_text(actor, max_len=64)
    chan = sanitize_irc_text(channel, max_len=64) or "channel"
    if kind == "kick":
        by = f" by {clean_actor}" if clean_actor else ""
        return (
            f"Kicked from {chan}{by}: {clean_reason}. "
            "Auto-rejoin is stopped — acknowledge or reconnect manually once resolved."
        )
    if kind == "banned":
        return f"Banned from {chan} (474): {clean_reason}. Auto-rejoin is stopped."
    if kind == "invite_only":
        return f"Cannot join {chan} — invite only (473): {clean_reason}."
    if kind == "registered_only":
        return (
            f"Cannot join {chan} — registered nick required (477): {clean_reason}. "
            "You can configure optional NickServ Identify in Settings."
        )
    if kind == "channel_full":
        return f"Cannot join {chan} — channel is full (471): {clean_reason}."
    if kind == "bad_key":
        return f"Cannot join {chan} — channel key required (475): {clean_reason}."
    if kind == "no_such_channel":
        return f"Channel {chan} does not exist (403): {clean_reason}."
    if kind == "too_many_channels":
        return f"Cannot join {chan} — too many channels joined (405): {clean_reason}."
    return f"Channel access blocked on {chan} ({kind}): {clean_reason}."


def compute_reconnect_backoff(attempt: int, base: float = 5.0, cap: float = 60.0) -> float:
    if attempt <= 0:
        return 0.0
    exp = min(int(attempt) - 1, 30)
    return float(min(cap, base * (2 ** exp)))


# ---------------------------------------------------------------------------
# 5. NickServ Reply Parser & Windows DPAPI Credential Protection
# ---------------------------------------------------------------------------


_AUTH_SERVICE_NICKS = frozenset({"nickserv", "x", "q", "services", "authserv"})


def parse_nickserv_reply(sender: str, text: str, service_name: str = "NickServ") -> Optional[str]:
    """Return 'ok', 'fail', or None for a NickServ / auth service response."""
    if not sender or not text:
        return None
    s_low = sender.strip().lower()
    want = (service_name or "NickServ").strip().lower()
    if s_low != want and s_low not in _AUTH_SERVICE_NICKS:
        return None
    lower = sanitize_irc_text(text).lower()
    fail_phrases = (
        "password incorrect",
        "invalid password",
        "authentication failed",
        "not registered",
        "isn't registered",
        "is not registered",
        "access denied",
        "invalid login",
        "bad password",
    )
    if any(p in lower for p in fail_phrases):
        return "fail"
    ok_phrases = (
        "password accepted",
        "you are now identified",
        "you are already identified",
        "you are already logged in",
        "authentication successful",
        "you are recognized",
        "logged in as",
    )
    if any(p in lower for p in ok_phrases):
        return "ok"
    return None


DPAPI_PREFIX = "dpapi:v1:"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def dpapi_protect(plaintext: str) -> str:
    """Encrypt a secret string using Windows DPAPI scoped to the current user."""
    if plaintext == "":
        return ""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI credential encryption is only available on Windows.")
    raw = plaintext.encode("utf-8")
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "IRCBookFetcher NickServ",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise RuntimeError("Windows DPAPI CryptProtectData failed.")
    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
    return DPAPI_PREFIX + base64.b64encode(protected).decode("ascii")


def dpapi_unprotect(token: str) -> str:
    """Decrypt a DPAPI-protected string produced by dpapi_protect()."""
    if not token:
        return ""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI credential decryption is only available on Windows.")
    if not token.startswith(DPAPI_PREFIX):
        raise ValueError("Invalid DPAPI token format.")
    try:
        raw = base64.b64decode(token[len(DPAPI_PREFIX) :].encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Corrupt DPAPI base64 token.") from exc
    if not raw:
        return ""
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise RuntimeError("Windows DPAPI CryptUnprotectData failed (different user or corrupt token).")
    try:
        plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
    return plain.decode("utf-8")
