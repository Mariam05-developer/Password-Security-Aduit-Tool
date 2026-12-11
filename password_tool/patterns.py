"""Detect predictable structures that password-cracking tools try first.

Each detector returns Match objects. A match covers password[start:end] and
carries an estimate of how many bits of guessing work that piece is worth.
Descriptions never include the matched text, so reports are safe to share.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable

from .compromised import CompromisedList, leet_variants


@dataclass(frozen=True)
class Match:
    kind: str
    start: int
    end: int
    bits: float
    description: str


KEYBOARD_LINES = [
    "`1234567890-=",
    "qwertyuiop[]",
    "asdfghjkl;'",
    "zxcvbnm,./",
    # Diagonal "columns" such as 1qaz / 2wsx.
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik,", "9ol.", "0p;/",
]

MIN_WORD = 4
MIN_SEQUENCE = 3
MIN_KEYBOARD = 4


def find_dictionary_words(password: str, words: CompromisedList) -> list[Match]:
    matches = []
    for start in range(len(password)):
        for end in range(start + MIN_WORD, len(password) + 1):
            piece = password[start:end]
            rank = words.rank(piece)
            substituted = False
            if rank is None and any(ch.isalpha() for ch in piece):
                ranks = [r for v in leet_variants(piece) if (r := words.rank(v))]
                if ranks:
                    rank, substituted = min(ranks), True
            if rank is None:
                continue
            bits = math.log2(rank + 1)
            if any(ch.isupper() for ch in piece):
                bits += 1
            if substituted:
                bits += 1
            description = "Common password or word"
            if substituted:
                description += " disguised with character substitutions"
            matches.append(Match("dictionary", start, end, bits, description))
    return matches


def find_sequences(password: str) -> list[Match]:
    """Runs of consecutive letters or digits, e.g. "abcd" or "9876"."""
    matches = []
    lowered = [ch.lower() for ch in password]
    start = 0
    while start < len(password) - 1:
        step = ord(lowered[start + 1][0]) - ord(lowered[start][0])
        end = start + 1
        if step in (1, -1):
            while (
                end < len(password)
                and ord(lowered[end][0]) - ord(lowered[end - 1][0]) == step
                and _same_class(password[end], password[end - 1])
            ):
                end += 1
        if end - start >= MIN_SEQUENCE:
            length = end - start
            matches.append(Match(
                "sequence", start, end, math.log2(52) + math.log2(length) + 1,
                f"Sequence of {length} consecutive characters",
            ))
            start = end
        else:
            start += 1
    return matches


def _same_class(a: str, b: str) -> bool:
    return (a.isascii() and b.isascii()
            and ((a.isalpha() and b.isalpha()) or (a.isdigit() and b.isdigit())))


def find_keyboard_walks(password: str) -> list[Match]:
    """Adjacent keys on a US QWERTY keyboard, forwards or backwards."""
    lines = KEYBOARD_LINES + [line[::-1] for line in KEYBOARD_LINES]
    lowered = password.lower()
    matches = []
    start = 0
    while start <= len(password) - MIN_KEYBOARD:
        end = start + MIN_KEYBOARD
        longest = 0
        while end <= len(password) and any(lowered[start:end] in line for line in lines):
            longest = end
            end += 1
        if longest:
            length = longest - start
            matches.append(Match(
                "keyboard", start, longest, math.log2(100) + math.log2(length) + 1,
                f"Keyboard pattern of {length} adjacent keys",
            ))
            start = longest
        else:
            start += 1
    return matches


def find_repeated_chars(password: str) -> list[Match]:
    return [
        Match(
            "repeat", m.start(), m.end(),
            math.log2(95) + math.log2(len(m.group())),
            f"Same character repeated {len(m.group())} times",
        )
        for m in re.finditer(r"(.)\1{2,}", password, re.DOTALL)
    ]


def find_repeated_blocks(password: str, words: CompromisedList) -> list[Match]:
    """A chunk repeated back to back, e.g. "abcabc"."""
    matches = []
    for m in re.finditer(r"(.{2,}?)\1+", password, re.DOTALL):
        block = m.group(1)
        if len(set(block)) == 1:
            continue  # already reported as a repeated character
        count = len(m.group()) // len(block)
        rank = words.rank(block)
        block_bits = math.log2(rank + 1) if rank else len(block) * math.log2(36)
        matches.append(Match(
            "repeat", m.start(), m.end(), block_bits + math.log2(count),
            f"Block of {len(block)} characters repeated {count} times",
        ))
    return matches


def find_dates(password: str) -> list[Match]:
    matches = []
    day = r"(?:0?[1-9]|[12]\d|3[01])"
    month = r"(?:0?[1-9]|1[0-2])"
    year = r"(?:19\d\d|20\d\d)"
    date_patterns = [
        rf"{day}(?P<sep>[-/. ]?){month}(?P=sep)(?:{year}|\d\d)",
        rf"{month}(?P<sep>[-/. ]?){day}(?P=sep)(?:{year}|\d\d)",
        rf"{year}(?P<sep>[-/. ]?){month}(?P=sep){day}",
    ]
    for pattern in date_patterns:
        # The lookahead lets matches overlap.
        for m in re.finditer(rf"(?=({pattern}))", password, re.ASCII):
            text = m.group(1)
            if len(text) < 6:
                continue
            matches.append(Match(
                "date", m.start(1), m.end(1), math.log2(365 * 120),
                "Looks like a date",
            ))
    for m in re.finditer(r"(?=((?:19|20)\d\d))", password, re.ASCII):
        matches.append(Match(
            "year", m.start(1), m.end(1), math.log2(150), "Looks like a year",
        ))
    return matches


def find_personal_info(password: str, user_inputs: Iterable[str]) -> list[Match]:
    """Names, usernames, email parts etc. that an attacker could look up."""
    lowered = password.lower()
    tokens = set()
    for value in user_inputs:
        tokens.add(value.lower())
        tokens.update(re.split(r"[\W_]+", value.lower()))
    matches = []
    for token in tokens:
        if len(token) < 3:
            continue
        for m in re.finditer(re.escape(token), lowered):
            matches.append(Match(
                "personal", m.start(), m.end(), 2.0,
                "Contains personal information (name, username, etc.)",
            ))
    return matches


def find_all(
    password: str,
    words: CompromisedList,
    user_inputs: Iterable[str] = (),
) -> list[Match]:
    matches = (
        find_dictionary_words(password, words)
        + find_sequences(password)
        + find_keyboard_walks(password)
        + find_repeated_chars(password)
        + find_repeated_blocks(password, words)
        + find_dates(password)
        + find_personal_info(password, user_inputs)
    )
    return sorted(matches, key=lambda m: (m.start, -m.end, m.kind))


def structure_warnings(password: str) -> list[str]:
    """Whole-password habits that make guessing easier."""
    warnings = []
    if not password:
        return warnings
    if password.isdigit():
        warnings.append("Uses digits only.")
    elif password.isalpha() and (password.islower() or password.isupper()):
        warnings.append("Uses letters of a single case only.")
    if re.fullmatch(r"[A-Z][a-z]+\d+[^A-Za-z0-9]*", password):
        warnings.append("Follows the predictable 'Capitalised word + digits' shape.")
    elif re.fullmatch(r"[A-Za-z]+(\d{1,4}|[^A-Za-z0-9]{1,2})", password):
        warnings.append("Only appends a few digits or symbols to a word.")
    if len(set(password)) <= len(password) / 3:
        warnings.append("Uses very few distinct characters.")
    return warnings
