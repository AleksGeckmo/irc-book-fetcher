"""Randomized, realistic IRC identity generator.

Generates natural word-based nicknames (rather than random hex/gibberish that
can trigger IRC anti-drone bots), plus randomized ident, realname, and CTCP
VERSION strings on every launch.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
import re

_ADJECTIVES = (
    "Amber",
    "Birch",
    "Cedar",
    "Clear",
    "Copper",
    "Crisp",
    "Drift",
    "Dusk",
    "Fable",
    "Fern",
    "Frost",
    "Harbor",
    "Hazel",
    "Indigo",
    "Ivory",
    "Linden",
    "Maple",
    "Meadow",
    "Misty",
    "Moss",
    "North",
    "Oak",
    "Quiet",
    "Reed",
    "River",
    "Rowan",
    "Sage",
    "Silver",
    "Slate",
    "Spruce",
    "Still",
    "Stone",
    "Swift",
    "Thorn",
    "Timber",
    "Willow",
)

_NOUNS = (
    "Atlas",
    "Brook",
    "Chapter",
    "Clover",
    "Creek",
    "Finch",
    "Folio",
    "Fox",
    "Grove",
    "Heron",
    "Lark",
    "Leaf",
    "Owl",
    "Page",
    "Pine",
    "Quill",
    "Reader",
    "Robin",
    "Shelf",
    "Sparrow",
    "Story",
    "Tome",
    "Trail",
    "Verse",
    "Wren",
)

_FIRST_NAMES = (
    "Alex",
    "Blake",
    "Casey",
    "Devon",
    "Ellis",
    "Finley",
    "Harper",
    "Jamie",
    "Jordan",
    "Logan",
    "Morgan",
    "Parker",
    "Quinn",
    "Riley",
    "Robin",
    "Rowan",
    "Sam",
    "Taylor",
)

_CTCP_VERSIONS = (
    "HexChat 2.16.2",
    "WeeChat 4.2.1",
    "irssi v1.4.5",
    "Halloy 2024.11",
    "AdiIRC 4.5",
    "Konversation 23.08.5",
    "KVIrc 5.2.0",
)

_VALID_NICK_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,11}$")


@dataclass(frozen=True)
class Identity:
    nick: str
    user: str
    realname: str
    ctcp_version: str

    def to_dict(self) -> dict:
        return {
            "nick": self.nick,
            "user": self.user,
            "realname": self.realname,
            "ctcp_version": self.ctcp_version,
        }


def generate_nick(rng: random.Random | None = None) -> str:
    """Generate a natural word-based IRC nick (max 12 chars for Undernet compat)."""
    r = rng or random.SystemRandom()
    for _ in range(30):
        adj = r.choice(_ADJECTIVES)
        noun = r.choice(_NOUNS)
        digits = f"{r.randint(10, 99)}"
        nick = f"{adj}{noun}{digits}"
        if len(nick) <= 12 and _VALID_NICK_RE.match(nick):
            return nick
        trimmed = f"{adj[:5]}{noun[:5]}{digits}"
        if len(trimmed) <= 12 and _VALID_NICK_RE.match(trimmed):
            return trimmed
    return f"Reader{r.randint(100, 999)}"


def generate_identity(rng: random.Random | None = None) -> Identity:
    """Generate a fresh random IRC identity for a session."""
    r = rng or random.SystemRandom()
    nick = generate_nick(r)
    user_base = r.choice(_FIRST_NAMES).lower()
    user = f"{user_base}{r.randint(10, 999)}"[:10]
    realname = f"{r.choice(_FIRST_NAMES)} {r.choice(_NOUNS)}"
    ctcp_version = r.choice(_CTCP_VERSIONS)
    return Identity(
        nick=nick,
        user=user,
        realname=realname,
        ctcp_version=ctcp_version,
    )
