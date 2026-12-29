"""Search result archive extractor and catalog parser.

Parses `#ebooks`-style `.txt` search result lists (received either inside a
`.zip` archive or as raw `.txt`) into clean, human-readable, deduplicated
catalog rows while always preserving the exact verbatim `!BotName ...` trigger.

Handles real-world bot conventions observed on IRCHighWay `#ebooks`:
- Firebound:         `!Firebound %03EBF6ED14E9% Author - Title (Retail).epub`
- Firetown:          `!Firetown 195227 Author - [Series 01] Title.epub`
- TrainFiles:        `!TrainFiles fc702c51df4f | Author - [Series 01] - Title (epub).rar`
- artemis_serv:      `!artemis_serv 6c2f66f13e95 | Title - Author.epub`
- Ashurbanipal:      `!Ashurbanipal fz7MnJl... - Author - Title [eng]  (EPUB) 1.4 MB`
- Oatmeal:           `!Oatmeal Author - (Series 01) - Title.epub`
- Ook / Pondering:   `!Ook Author - Series 04 (epub).rar`
- peapod:            `!peapod Series - Volume 01 [Yen Press][Kobo].epub`
- Bsk / Horla:       `!Bsk Author - Title (Retail).epub`
"""

from __future__ import annotations

from dataclasses import dataclass
import io
import re
from typing import Dict, List, Optional, Set, Tuple
import zipfile

_EBOOK_EXTENSIONS = {
    "EPUB",
    "PDF",
    "MOBI",
    "AZW3",
    "AZW",
    "KF8",
    "FB2",
    "DJVU",
    "LIT",
    "RTF",
    "TXT",
    "CBZ",
    "CBR",
    "DOC",
    "DOCX",
    "HTML",
}

_AUDIO_EXTENSIONS = {"M4B", "MP3", "OGG", "OPUS", "M4A", "FLAC", "AAC"}
_ARCHIVE_EXTENSIONS = {"ZIP", "RAR", "7Z"}

_SIZE_RE = re.compile(
    r"(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>B|KB|K|MB|M|GB|G)\b",
    re.IGNORECASE,
)

_UNIT_MULT = {
    "B": 1,
    "K": 1024,
    "KB": 1024,
    "M": 1024 * 1024,
    "MB": 1024 * 1024,
    "G": 1024 * 1024 * 1024,
    "GB": 1024 * 1024 * 1024,
}

_EXT_SUFFIX_RE = re.compile(r"\.([A-Za-z0-9]{2,5})$")
_SERIES_BRACKET_RE = re.compile(r"\[[^\]]+\]")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

# Ashurbanipal-style trailing format + size + optional category:
#   "Title [eng]  (EPUB) 1.4 MB"
#   "Title (audiobook) (Narrated by: ...)  (M4B) 640.5 MB - [Literature & Fiction]"
_PAREN_FMT_SIZE_RE = re.compile(
    r"\s+\((?P<fmt>EPUB|PDF|MOBI|AZW3|AZW|KF8|FB2|DJVU|TXT|DOCX|RTF|LIT|CBZ|CBR|M4B|M4A|MP3|OGG|OPUS|FLAC|AAC|ZIP|RAR|7Z)\)"
    r"\s+(?P<size>\d+(?:\.\d+)?\s*(?:B|KB|K|MB|M|GB|G))"
    r"(?:\s*-\s*\[[^\]]+\])?\s*$",
    re.IGNORECASE,
)

# Inner format tags before archive extension, e.g. "(epub).rar", "(audiobook).zip"
_INNER_FMT_TAG_RE = re.compile(
    r"\s*\((?P<tag>epub|pdf|mobi|azw3|azw|kf8|fb2|djvu|txt|docx|rtf|lit|cbz|cbr|audiobook|m4b|m4a|mp3|opus|flac|aac)\)\s*$",
    re.IGNORECASE,
)

# Bot-specific ID prefixes (stripped for display/sorting/dedupe only)
_BOT_PREFIX_RES = (
    re.compile(r"^(?:%[A-Za-z0-9_-]+%\s+)+"),           # Firebound: %03EBF6ED14E9%
    re.compile(r"^[0-9a-fA-F]{6,16}\s*\|\s*"),          # TrainFiles / artemis_serv: fc702c51df4f |
    re.compile(r"^[A-Za-z0-9+/=_-]{16,32}\s+-\s+"),     # Ashurbanipal: /1uz+aw/KqNEnl4Fzpcr6A -
)
_FIRETOWN_PREFIX_RE = re.compile(r"^\d{4,8}\s+")        # Firetown: 195227

# Display-only noise tags to strip from title/author
_NOISE_BRACKET_RE = re.compile(
    r"\s*\[(?:[0-9A-Fa-f]{8}|eng|english|yen\s+press|kobo|pzg|retail|v\d+(?:\.\d+)?|calibre|"
    r"azw3|epub|mobi|pdf|illustrated|unabridged|fixed\s+layout)\]\s*",
    re.IGNORECASE,
)
_NOISE_PAREN_RE = re.compile(
    r"\s*\((?:retail|v\d+(?:\.\d+)?|epub|mobi|pdf|azw3|azw|audiobook|unabridged|eng|english)\)\s*",
    re.IGNORECASE,
)

# Detect series-first pattern: "Goblin Slayer - Vol 06", "Goblin Slayer - Volume 02", etc.
_VOLUME_HEAD_RE = re.compile(
    r"^(?:vol(?:ume)?\.?\s*\d+|book\s*\d+|part\s*\d+|ch(?:apter)?\.?\s*\d+|#\s*\d+|"
    r"side\s+story)\b",
    re.IGNORECASE,
)

# Detect "[Series 01]" or "(Series 01)" middle segment
_WRAPPED_SERIES_RE = re.compile(r"^[\[(]([^\]\)]+)[\])]$")

# Detect "Title by Author" (supports initials like J.K. Rowling / A. E. van Vogt, Dr. Seuss, O'Brien)
_BY_AUTHOR_RE = re.compile(
    r"^(.+?)\s+by\s+("
    r"(?:(?:[A-Z]\.(?:\s*[A-Z]\.)*\s+)|(?:(?:Dr|Mr|Mrs|Ms|Prof|Sir|St)\.?\s+)|(?:[A-Z][a-zA-Z'\-]+\s+))"
    r"(?:(?:van|von|de|del|della|da|di|du|la|le|st\.?|mac|mc)\s+)*"
    r"[A-Z][a-zA-Z'\-]{1,}"
    r"(?:\s+[A-Z][a-zA-Z'\-]{1,})?"
    r")$"
)


@dataclass
class CatalogEntry:
    raw_trigger: str
    bot: str
    channel: str
    filename: str
    author: str
    title: str
    format: str
    size_text: str
    size_bytes: int
    dedupe_key: str

    def to_dict(self) -> dict:
        return {
            "raw_trigger": self.raw_trigger,
            "bot": self.bot,
            "channel": self.channel,
            "filename": self.filename,
            "author": self.author,
            "title": self.title,
            "format": self.format,
            "size_text": self.size_text,
            "size_bytes": self.size_bytes,
            "dedupe_key": self.dedupe_key,
        }


def _decode_bytes(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", errors="replace")


_MAX_SEARCH_ARCHIVE_UNCOMPRESSED = 20 * 1024 * 1024  # 20 MB ZIP bomb guard


def extract_text_from_archive(data: bytes, filename: str = "", *, max_bytes: int = _MAX_SEARCH_ARCHIVE_UNCOMPRESSED) -> str:
    """Extract search result text from a `.zip` archive or raw `.txt` payload safely."""
    is_zip = filename.lower().endswith(".zip") or data[:4] == b"PK\x03\x04"
    if is_zip:
        try:
            texts: List[str] = []
            total_read = 0
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = [n for n in zf.namelist() if not n.endswith("/")]
                txt_names = [n for n in names if n.lower().endswith(".txt")]
                targets = txt_names if txt_names else names
                for name in targets:
                    chunks: List[bytes] = []
                    with zf.open(name, "r") as fh:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            total_read += len(chunk)
                            if total_read > max_bytes:
                                raise ValueError(
                                    f"Search archive exceeded safe decompressed size limit ({max_bytes // (1024 * 1024)} MB)."
                                )
                            chunks.append(chunk)
                    texts.append(_decode_bytes(b"".join(chunks)))
            return "\n".join(texts)
        except zipfile.BadZipFile:
            # If misnamed plain text (no PK magic), fall back to decoding as text
            if data[:4] == b"PK\x03\x04":
                raise
    if len(data) > max_bytes:
        raise ValueError(
            f"Search list exceeded safe size limit ({max_bytes // (1024 * 1024)} MB)."
        )
    return _decode_bytes(data)


def _parse_size(text: str) -> Tuple[str, int]:
    match = _SIZE_RE.search(text or "")
    if not match:
        return "", 0
    num = float(match.group("num"))
    unit = match.group("unit").upper()
    if unit == "K":
        display_unit = "KB"
    elif unit == "M":
        display_unit = "MB"
    elif unit == "G":
        display_unit = "GB"
    else:
        display_unit = unit
    size_bytes = int(num * _UNIT_MULT.get(unit, 1))
    num_str = f"{num:.2f}".rstrip("0").rstrip(".")
    return f"{num_str} {display_unit}", size_bytes


def _strip_bot_prefixes(text: str, bot: str = "") -> str:
    work = text.strip()
    is_firetown = (bot or "").lower() == "firetown"
    changed = True
    while changed:
        changed = False
        if is_firetown:
            new_work = _FIRETOWN_PREFIX_RE.sub("", work, count=1).strip()
            if new_work != work:
                work = new_work
                changed = True
        for pat in _BOT_PREFIX_RES:
            new_work = pat.sub("", work, count=1).strip()
            if new_work != work:
                work = new_work
                changed = True
    return work


def _detect_format_size_stem(filename: str, existing_size_text: str = "", existing_size_bytes: int = 0) -> Tuple[str, str, int, str]:
    """Return (format, size_text, size_bytes, stem)."""
    clean = filename.strip()
    size_text = existing_size_text
    size_bytes = existing_size_bytes

    # 1. Check Ashurbanipal-style " ... (EPUB) 1.4 MB - [Category]"
    m_paren = _PAREN_FMT_SIZE_RE.search(clean)
    if m_paren:
        raw_fmt = m_paren.group("fmt").upper()
        st, sb = _parse_size(m_paren.group("size"))
        if st:
            size_text, size_bytes = st, sb
        stem = clean[: m_paren.start()].strip()
        fmt = "AUDIO" if raw_fmt in _AUDIO_EXTENSIONS else raw_fmt
        return fmt, size_text, size_bytes, stem

    # 2. Extension-based detection
    fmt = "OTHER"
    stem = clean
    m = _EXT_SUFFIX_RE.search(stem)
    if m:
        ext = m.group(1).upper()
        if ext in _ARCHIVE_EXTENSIONS:
            without_arch = stem[: m.start()].strip()
            # Check ".epub.zip" / ".epub.rar"
            m2 = _EXT_SUFFIX_RE.search(without_arch)
            m_tag = _INNER_FMT_TAG_RE.search(without_arch)
            if m2 and m2.group(1).upper() in (_EBOOK_EXTENSIONS | _AUDIO_EXTENSIONS):
                inner = m2.group(1).upper()
                stem = without_arch[: m2.start()].strip()
                if inner in _AUDIO_EXTENSIONS:
                    fmt = "AUDIO"
                elif ext == "ZIP":
                    fmt = inner
                else:
                    fmt = f"{inner} ({ext})"
            elif m_tag:
                tag = m_tag.group("tag").upper()
                stem = without_arch[: m_tag.start()].strip()
                if tag == "AUDIOBOOK" or tag in _AUDIO_EXTENSIONS:
                    fmt = "AUDIO"
                elif ext == "ZIP":
                    fmt = tag
                else:
                    fmt = f"{tag} ({ext})"
            else:
                fmt = ext
                stem = without_arch
        elif ext in _AUDIO_EXTENSIONS:
            fmt = "AUDIO"
            stem = stem[: m.start()].strip()
        elif ext in _EBOOK_EXTENSIONS:
            fmt = ext
            stem = stem[: m.start()].strip()

    return fmt, size_text, size_bytes, stem


def _clean_display_text(text: str) -> str:
    work = text.strip()
    work = _NOISE_BRACKET_RE.sub(" ", work)
    work = _NOISE_PAREN_RE.sub(" ", work)
    # Replace filename-escaped "_ " with ": " (e.g., "Side Story_ Year One")
    work = work.replace("_ ", ": ")
    work = re.sub(r"\s+", " ", work).strip(" -–—:")
    return work


def _split_author_title(stem: str, bot: str = "") -> Tuple[str, str]:
    work = _strip_bot_prefixes(stem, bot=bot)
    work = _clean_display_text(work)
    if not work:
        return "—", stem.strip()

    # Check "Title by Author" (only if no " - " separator; reject repeated-word phrases like "Step by Step Guide")
    if " - " not in work:
        m_by = _BY_AUTHOR_RE.match(work)
        if m_by:
            cand_title = m_by.group(1).strip()
            cand_author = m_by.group(2).strip()
            t_words = cand_title.split()
            a_words = cand_author.split()
            if t_words and a_words and t_words[-1].lower() != a_words[0].lower():
                return cand_author, cand_title

    parts = [p.strip() for p in re.split(r"\s+-\s+", work) if p.strip()]
    if len(parts) >= 3:
        author = parts[0]
        # Handle "Author - [Series 01] - Title" or "Author - (Series 01) - Title"
        m_ser = _WRAPPED_SERIES_RE.match(parts[1])
        if m_ser:
            series_inner = m_ser.group(1).strip()
            rest_title = " - ".join(parts[2:])
            title = f"{rest_title} [{series_inner}]" if series_inner.lower() not in rest_title.lower() else rest_title
            return author, title
        # Series-first with 3 parts: "Series - Vol 01 - Subtitle"
        if _VOLUME_HEAD_RE.match(parts[1]):
            return "—", " — ".join(parts)
        return author, " - ".join(parts[1:])

    if len(parts) == 2:
        left, right = parts[0], parts[1]
        # If right side looks like a volume/book/part ("Goblin Slayer - Vol 06"), it's a series, not an author!
        if _VOLUME_HEAD_RE.match(right):
            return "—", f"{left} — {right}"
        # artemis_serv often formats "Title - Author"
        if bot.lower() == "artemis_serv":
            return right, left
        return left, right

    return "—", work


def _normalize_key_part(value: str) -> str:
    cleaned = _SERIES_BRACKET_RE.sub(" ", value or "")
    cleaned = cleaned.lower()
    cleaned = re.sub(r"\bvolume\b", "vol", cleaned)
    cleaned = _NON_ALNUM_RE.sub(" ", cleaned).strip()
    return cleaned


def _base_format(fmt: str) -> str:
    f = (fmt or "OTHER").upper().strip()
    if " (" in f:
        return f.split(" (", 1)[0]
    return f


def _make_dedupe_key(author: str, title: str, fmt: str) -> str:
    a = _normalize_key_part("" if author in ("—", "Unknown") else author)
    t = _normalize_key_part(title)
    f = _base_format(fmt)
    return f"{a}|{t}|{f}"


def parse_trigger_line(line: str, channel: str = "") -> CatalogEntry | None:
    """Parse a single `!BotName ...` line into a CatalogEntry."""
    raw = line.strip()
    if not raw or not raw.startswith("!"):
        return None

    info_part = ""
    trigger_part = raw
    info_split = re.split(r"::INFO::", raw, maxsplit=1, flags=re.IGNORECASE)
    if len(info_split) == 2:
        trigger_part = info_split[0].strip()
        info_part = info_split[1].strip()

    # Preserve \t (\x09) until after tab-separated size check
    trigger_part = re.sub(r"[\x00-\x08\x0a-\x1f\x7f]+", "", trigger_part).strip()
    m = re.match(r"^!(\S+)\s+(.+)$", trigger_part)
    if not m:
        return None
    bot = m.group(1)
    filename = m.group(2).strip()

    if not info_part:
        tail_match = re.search(
            r"(?:\t|\s{2,})(\d+(?:\.\d+)?\s*(?:B|KB|K|MB|M|GB|G))\s*$",
            filename,
            flags=re.IGNORECASE,
        )
        if tail_match and not _PAREN_FMT_SIZE_RE.search(filename):
            info_part = tail_match.group(1)
            filename = filename[: tail_match.start()].strip()

    filename = filename.replace("\t", " ").strip()
    trigger_part = f"!{bot} {filename}"

    size_text, size_bytes = _parse_size(info_part)
    if not size_text and len(raw) > len(trigger_part):
        size_text, size_bytes = _parse_size(raw[len(trigger_part) :])

    fmt, size_text, size_bytes, stem = _detect_format_size_stem(filename, size_text, size_bytes)
    author, title = _split_author_title(stem, bot=bot)
    dedupe_key = _make_dedupe_key(author, title, fmt)

    return CatalogEntry(
        raw_trigger=trigger_part,
        bot=bot,
        channel=channel,
        filename=filename,
        author=author,
        title=title,
        format=fmt,
        size_text=size_text,
        size_bytes=size_bytes,
        dedupe_key=dedupe_key,
    )


def parse_search_results(text: str, channel: str = "") -> List[CatalogEntry]:
    """Parse raw search result text lines into CatalogEntry objects."""
    entries: List[CatalogEntry] = []
    seen_exact = set()

    for raw_line in text.splitlines():
        entry = parse_trigger_line(raw_line, channel=channel)
        if entry is None or entry.raw_trigger in seen_exact:
            continue
        seen_exact.add(entry.raw_trigger)
        entries.append(entry)

    return entries


def reparse_entry(entry: dict) -> dict:
    """Re-parse an existing DB row using the latest parser rules (verbatim trigger kept)."""
    raw_trigger = str(entry.get("raw_trigger", ""))
    channel = str(entry.get("channel", ""))
    parsed = parse_trigger_line(raw_trigger, channel=channel)
    if parsed is None:
        return dict(entry)
    merged = dict(entry)
    merged["author"] = parsed.author
    merged["title"] = parsed.title
    merged["format"] = parsed.format
    merged["dedupe_key"] = parsed.dedupe_key
    if parsed.size_text:
        merged["size_text"] = parsed.size_text
        merged["size_bytes"] = parsed.size_bytes
    return merged


def deduplicate_entries(
    entries: List[dict],
    *,
    deprioritized_bots: Optional[Set[str]] = None,
) -> List[dict]:
    """Group entries by dedupe_key, preferring active non-RAR copies with size info."""
    dep = {b.lower() for b in (deprioritized_bots or set())}
    groups: Dict[str, List[dict]] = {}
    order: List[str] = []
    for entry in entries:
        key = entry.get("dedupe_key") or f"{entry.get('author')}|{entry.get('title')}|{entry.get('format')}"
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(entry)

    result: List[dict] = []
    for key in order:
        group = groups[key]
        # Prefer non-deprioritized bots, direct (non-RAR) formats, and known file size
        def _rank(item: dict) -> Tuple[int, int, int]:
            not_dep = 0 if str(item.get("bot", "")).lower() in dep else 1
            fmt = str(item.get("format", "")).upper()
            is_direct = 1 if "(RAR)" not in fmt and "(7Z)" not in fmt and fmt not in ("RAR", "7Z") else 0
            has_size = 1 if int(item.get("size_bytes", 0) or 0) > 0 else 0
            return (not_dep, is_direct, has_size)

        ranked = sorted(group, key=_rank, reverse=True)
        primary = dict(ranked[0])
        primary["bot_count"] = len(group)
        primary["alt_entries"] = ranked[1:]
        result.append(primary)
    return result
