# Password Security and Audit Tool

A command-line tool that evaluates password strength, detects predictable
patterns, demonstrates hashing and salting, and checks passwords against a
local list of known compromised examples. It runs fully offline and needs only
Python 3.10 or newer (no third-party packages).

## Usage

Run these from the project folder.

| Command | What it does |
| --- | --- |
| `python -m password_tool` | Interactive menu |
| `python -m password_tool check` | Evaluate one password (hidden prompt) |
| `python -m password_tool check --user-input alice` | Also flag personal details |
| `python -m password_tool demo` | Hashing and salting walk-through |
| `python -m password_tool hash` | Create a salted scrypt hash |
| `python -m password_tool hash --algorithm pbkdf2_sha256` | Use PBKDF2 instead |
| `python -m password_tool verify` | Verify a password against a hash |
| `python -m password_tool audit examples/sample_accounts.csv -o report.csv` | Audit many accounts |

Use your own list with `--wordlist`, placed before the command:
`python -m password_tool --wordlist my_list.txt check`

Exit codes: `0` success, `1` weak password / mismatch / accounts needing
action, `2` error, `130` cancelled.

## How it works

**Strength.** Each character is either guessed by brute force or covered by a
detected pattern, and a dynamic programme picks the cheapest combination. The
result in bits maps to a score from 0 to 4. A listed password scores 0 (or at
most 1 for a variation), and anything under 8 characters scores at most 1.

**Patterns.** Common words (including leetspeak such as `p@ssw0rd`), letter and
digit sequences, keyboard walks, repeated characters and blocks, dates and
years, personal details, and the "Word123!" shape.

**Compromised list.** `password_tool/data/common_passwords.txt` is matched
exactly, ignoring case, and against simple variations.

**Hashing.** scrypt (N=2^17, r=8, p=1) or PBKDF2-HMAC-SHA256 (600,000
iterations), each with a random 16-byte salt and constant-time verification,
following the OWASP Password Storage Cheat Sheet.

## Layout

```
password_tool/
  cli.py          command-line interface
  strength.py     scoring and crack-time estimates
  patterns.py     pattern detectors
  compromised.py  local compromised-list lookup
  hashing.py      salted hashing and verification
  demo.py         hashing and salting demonstration
  audit.py        batch CSV audit
  data/           sample compromised list
tests/            unit tests
examples/         fictional accounts for the audit command
```

## Tests

```
python -m unittest discover -s tests -v
```

## Limitations and safe use

- The bundled list is a small illustrative sample, not a breach database. "Not
  found" does not mean a password has never been exposed.
- Strength scores and crack times are heuristic estimates with assumed attacker
  speeds. Word detection only knows the words in the list, and keyboard
  patterns assume a US QWERTY layout.
- Only the first 128 characters are scanned and counted toward strength.
- Words missing from the list are scored as random characters, so passphrases
  and ordinary words can be rated stronger than they are.
- This is a learning project. In production, use a maintained password hashing
  library (for example Argon2id).
- Audit CSV files contain plain-text passwords. Only audit data you are
  authorised to handle, prefer test data, and delete the file afterwards.
