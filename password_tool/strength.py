"""Estimate password strength.

The estimate finds the *cheapest* way to describe a password: every character
is either guessed by brute force or covered by a detected pattern. This is a
simplified version of the idea behind Dropbox's zxcvbn. It is a heuristic for
teaching, not a guarantee.
"""

from __future__ import annotations

import math
import string
from dataclasses import dataclass, field
from typing import Iterable

from . import patterns
from .compromised import BreachResult, CompromisedList

LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
SCORE_THRESHOLDS = [28, 36, 60, 80]  # bits needed to reach scores 1..4

MIN_LENGTH = 8
RECOMMENDED_LENGTH = 15
# Pattern search is quadratic or worse, so only this many characters are scanned.
MAX_ANALYSED = 128

# Guesses per second for illustrative attacker models.
ATTACK_SCENARIOS = {
    "Online, rate limited (10/s)": 1e1,
    "Offline, slow hash (10 thousand/s)": 1e4,
    "Offline, fast unsalted hash (10 billion/s)": 1e10,
}


@dataclass
class Report:
    length: int
    pool_size: int
    brute_force_bits: float
    estimated_bits: float
    score: int
    breach: BreachResult
    matches: list[patterns.Match] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return LABELS[self.score]

    @property
    def crack_times(self) -> dict[str, str]:
        # On average an attacker searches half the space.
        guesses = 2 ** max(min(self.estimated_bits, 1000) - 1, 0)
        return {
            name: format_duration(guesses / rate)
            for name, rate in ATTACK_SCENARIOS.items()
        }


def character_pool(password: str) -> int:
    pool = 0
    for chars in (string.ascii_lowercase, string.ascii_uppercase,
                  string.digits, string.punctuation + " "):
        if any(ch in chars for ch in password):
            pool += len(chars)
    if any(not ch.isascii() or not ch.isprintable() for ch in password):
        pool += 100  # conservative allowance for other characters
    return pool


def _cheapest_bits(length: int, char_bits: float,
                   matches: list[patterns.Match]) -> float:
    """Dynamic programme: minimum bits needed to build the whole password."""
    ending_at: dict[int, list[patterns.Match]] = {}
    for match in matches:
        ending_at.setdefault(match.end, []).append(match)

    best = [0.0] * (length + 1)
    for i in range(1, length + 1):
        best[i] = best[i - 1] + char_bits
        for match in ending_at.get(i, []):
            # +1 bit for the attacker having to choose how to combine pieces.
            joined = best[match.start] + match.bits + (1 if match.start else 0)
            best[i] = min(best[i], joined)
    return best[length]


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    units = [("year", 31_557_600), ("day", 86_400), ("hour", 3_600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "year" and value >= 1e6:
                return "more than a million years"
            whole = int(value)
            return f"about {whole:,} {name}{'s' if whole != 1 else ''}"
    return "less than a second"


def evaluate(password: str, words: CompromisedList,
             user_inputs: Iterable[str] = ()) -> Report:
    length = len(password)
    pool = character_pool(password)
    char_bits = math.log2(pool) if pool else 0.0
    brute_bits = length * char_bits

    head = password[:MAX_ANALYSED]
    matches = patterns.find_all(head, words, user_inputs)
    bits = _cheapest_bits(len(head), char_bits, matches)
    # Characters beyond the scanned part earn nothing: they could be filler.

    breach = words.check(password)
    if breach.found:
        # A listed password falls to a dictionary attack whatever it looks like.
        extra = {"exact": 0, "case": 2, "variant": 10}[breach.kind]
        bits = min(bits, math.log2(breach.rank + 1) + extra)

    score = sum(bits >= threshold for threshold in SCORE_THRESHOLDS)
    if breach.found:
        score = 0 if breach.kind in ("exact", "case") else min(score, 1)
    if length < MIN_LENGTH:
        score = min(score, 1)

    report = Report(
        length=length,
        pool_size=pool,
        brute_force_bits=brute_bits,
        estimated_bits=bits,
        score=score,
        breach=breach,
        matches=_prune(matches),
        warnings=patterns.structure_warnings(password),
    )
    report.suggestions = _suggest(report)
    return report


def _prune(matches: list[patterns.Match]) -> list[patterns.Match]:
    """Drop matches that sit inside a longer one, to keep the report readable."""
    kept: list[patterns.Match] = []
    # Longest first; for equal spans, keep the cheapest explanation.
    for m in sorted(matches, key=lambda m: (m.start - m.end, m.bits)):
        inside = any(k.start <= m.start and m.end <= k.end for k in kept)
        # Personal information is always worth showing.
        if not inside or (m.kind == "personal"
                          and all(k.kind != "personal" for k in kept)):
            kept.append(m)
    return sorted(kept, key=lambda m: (m.start, m.end))


def _suggest(report: Report) -> list[str]:
    tips = []
    kinds = {m.kind for m in report.matches}
    if report.breach.found:
        tips.append("Do not use this password anywhere; choose an unrelated one.")
    if report.length < MIN_LENGTH:
        tips.append(f"Use at least {MIN_LENGTH} characters.")
    if report.length < RECOMMENDED_LENGTH and report.score < 4:
        tips.append(f"Aim for {RECOMMENDED_LENGTH}+ characters, for example "
                    "several random unrelated words.")
    if "dictionary" in kinds:
        tips.append("Avoid common words; swapping letters for symbols barely helps.")
    if kinds & {"sequence", "keyboard", "repeat"}:
        tips.append("Avoid sequences, keyboard rows and repetition.")
    if kinds & {"date", "year"}:
        tips.append("Leave out dates and years.")
    if "personal" in kinds:
        tips.append("Leave out names, usernames and other personal details.")
    if report.score < 4:
        tips.append("A password manager can generate and store unique random passwords.")
    return tips
