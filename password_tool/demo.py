"""Walk-through showing why salting and slow hashing matter.

Everything runs on made-up accounts and the local wordlist; nothing is stored.
"""

from __future__ import annotations

import secrets
import time

from . import hashing
from .compromised import CompromisedList

DEMO_USERS = {
    "alice": "sunshine",
    "bob": "sunshine",          # same password as alice
    "carol": "dragon123",
    "dave": "Vq7#mL2x!pRz9wKd",  # random, not in any list
}


def _heading(text: str) -> None:
    print(f"\n{text}\n{'-' * len(text)}")


def run(words: CompromisedList) -> None:
    print("Hashing and salting demonstration (fictional accounts)")
    for user, password in DEMO_USERS.items():
        print(f"  {user:<6} {password}")

    _heading("1. Unsalted fast hash (SHA-256) - insecure")
    unsalted = {u: hashing.fast_hash(p) for u, p in DEMO_USERS.items()}
    for user, digest in unsalted.items():
        print(f"  {user:<6} {digest[:40]}...")
    print("  alice and bob have identical hashes, revealing a shared password.")

    # One pass over the wordlist builds a table that works against every user.
    start = time.perf_counter()
    table = {hashing.fast_hash(word): word for word in words.entries()}
    cracked = {u: table[d] for u, d in unsalted.items() if d in table}
    elapsed = time.perf_counter() - start
    print(f"\n  Dictionary attack: {len(words)} hash computations, "
          f"{elapsed * 1000:.2f} ms")
    for user, password in cracked.items():
        print(f"    cracked {user}: {password}")

    _heading("2. Salted fast hash - better, still too fast")
    salted = {}
    for user, password in DEMO_USERS.items():
        salt = secrets.token_bytes(hashing.SALT_BYTES)
        salted[user] = (salt, hashing.fast_hash(password, salt))
        print(f"  {user:<6} salt={salt.hex()[:12]}...  "
              f"hash={salted[user][1][:24]}...")
    print("  alice and bob now differ, and a precomputed table is useless.")

    start = time.perf_counter()
    attempts = 0
    found = []
    for user, (salt, digest) in salted.items():
        for word in words.entries():
            attempts += 1
            if hashing.fast_hash(word, salt) == digest:
                found.append(user)
                break
    elapsed = time.perf_counter() - start
    print(f"\n  The attacker must now attack each user separately: "
          f"{attempts} computations, {elapsed * 1000:.2f} ms")
    print(f"  Still cracked: {', '.join(found)}")

    _heading("3. Salted slow hash - how passwords should be stored")
    for algorithm in hashing.ALGORITHMS:
        start = time.perf_counter()
        record = hashing.hash_password(DEMO_USERS["alice"], algorithm)
        elapsed = time.perf_counter() - start
        print(f"\n  {algorithm}: {elapsed * 1000:.0f} ms per guess")
        print(f"  {record}")
        print(f"  correct password verifies: "
              f"{hashing.verify_password(DEMO_USERS['alice'], record)}")
        print(f"  wrong password verifies:   "
              f"{hashing.verify_password('Sunshine', record)}")
        print(f"  trying the whole list against ONE user: about "
              f"{elapsed * len(words):.0f} s")

    _heading("Takeaways")
    print("  * Salts make identical passwords look different and defeat "
          "precomputed tables.")
    print("  * Slow, memory-hard functions make every guess expensive.")
    print("  * Neither rescues a common password: it is still guessed early.")
