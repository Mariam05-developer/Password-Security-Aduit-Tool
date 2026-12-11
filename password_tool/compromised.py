"""Check passwords against a local list of known compromised examples."""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_WORDLIST = Path(__file__).parent / "data" / "common_passwords.txt"

# Common "leetspeak" substitutions. Some symbols are ambiguous ("1" may be i or l).
LEET_MAP = {
    "@": "a",
    "4": "a",
    "8": "b",
    "3": "e",
    "9": "g",
    "1": "il",
    "!": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
}

MAX_LEET_VARIANTS = 64


def leet_variants(text: str) -> set[str]:
    """Return lowercase readings of *text* with leetspeak substitutions undone."""
    lowered = text.lower()
    if not any(ch in LEET_MAP for ch in lowered):
        return set()
    choices = [LEET_MAP.get(ch, ch) for ch in lowered]
    variants = ("".join(p) for p in itertools.product(*choices))
    return set(itertools.islice(variants, MAX_LEET_VARIANTS))


@dataclass(frozen=True)
class BreachResult:
    found: bool
    kind: str = ""  # "exact", "case" or "variant"
    rank: int = 0   # 1 = most common entry in the list

    def describe(self) -> str:
        if not self.found:
            return "Not found in the local compromised list."
        label = {
            "exact": "Exact match",
            "case": "Match ignoring upper/lower case",
            "variant": "Simple variation of an entry (substitutions or added digits/symbols)",
        }[self.kind]
        return f"{label} in the local compromised list (rank {self.rank})."


class CompromisedList:
    def __init__(self, entries: Iterable[str]):
        self._exact: dict[str, int] = {}
        self._lower: dict[str, int] = {}
        for entry in entries:
            if not entry or entry in self._exact:
                continue
            rank = len(self._exact) + 1
            self._exact[entry] = rank
            self._lower.setdefault(entry.lower(), rank)

    @classmethod
    def load(cls, path: str | Path = DEFAULT_WORDLIST) -> "CompromisedList":
        """Load one password per line. Blank lines and "#" comments are skipped.

        Real entries that start with "#" therefore cannot be listed.
        Undecodable bytes are replaced, as public wordlists often mix encodings.
        """
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            lines = (line.rstrip("\r\n") for line in handle)
            return cls(line for line in lines if not line.startswith("#"))

    def __len__(self) -> int:
        return len(self._exact)

    def rank(self, word: str) -> int | None:
        """Case-insensitive rank lookup, or None if the word is not listed."""
        return self._lower.get(word.lower())

    def entries(self) -> Iterable[str]:
        """Entries from most to least common."""
        return self._exact.keys()

    def check(self, password: str) -> BreachResult:
        if password in self._exact:
            return BreachResult(True, "exact", self._exact[password])

        lowered = password.lower()
        if lowered in self._lower:
            return BreachResult(True, "case", self._lower[lowered])

        # Variants: undo substitutions, and drop digits/symbols tacked on the ends.
        trimmed = lowered.strip("0123456789!@#$%^&*()-_=+.?,;:")
        candidates = leet_variants(lowered)
        if len(trimmed) >= 4:
            candidates.add(trimmed)
            candidates |= leet_variants(trimmed)

        ranks = [self._lower[c] for c in candidates if c in self._lower]
        if ranks:
            return BreachResult(True, "variant", min(ranks))
        return BreachResult(False)
