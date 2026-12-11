"""Command-line interface.

Passwords are read from a hidden prompt (or stdin), never from command-line
arguments, which would end up in shell history and process listings.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from . import __version__, audit, demo, hashing
from .compromised import DEFAULT_WORDLIST, CompromisedList
from .strength import Report, evaluate


def read_password(use_stdin: bool, prompt: str = "Password (hidden): ") -> str:
    if use_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass(prompt)
    if not password:
        raise ValueError("No password entered")
    return password


def print_report(report: Report) -> None:
    bar = "#" * (report.score + 1) + "." * (4 - report.score)
    print(f"\nStrength: [{bar}] {report.label} ({report.score}/4)")
    print(f"Length: {report.length}   Character pool: {report.pool_size}")
    print(f"Brute-force entropy: {report.brute_force_bits:.1f} bits")
    print(f"Estimated entropy after patterns: {report.estimated_bits:.1f} bits")

    print(f"\nCompromised check:\n  {report.breach.describe()}")

    print("\nPatterns found:")
    findings = [f"{m.description} (characters {m.start + 1}-{m.end})"
                for m in report.matches] + report.warnings
    for finding in findings or ["None detected."]:
        print(f"  - {finding}")

    print("\nEstimated time to crack:")
    for scenario, duration in report.crack_times.items():
        print(f"  {scenario:<44} {duration}")

    if report.suggestions:
        print("\nSuggestions:")
        for tip in report.suggestions:
            print(f"  - {tip}")


def cmd_check(args: argparse.Namespace, words: CompromisedList) -> int:
    password = read_password(args.stdin)
    report = evaluate(password, words, user_inputs=args.user_input)
    print_report(report)
    return 0 if report.score >= 3 else 1


def cmd_audit(args: argparse.Namespace, words: CompromisedList) -> int:
    if args.output and os.path.exists(args.output) and os.path.samefile(
            args.output, args.file):
        raise ValueError("The output file must differ from the input file")
    results = audit.audit(audit.read_accounts(args.file), words)

    print(f"\n{'Username':<20} {'Rating':<12} {'Action':<7} Issues")
    print("-" * 72)
    for r in results:
        # repr-style escaping keeps control characters out of the terminal.
        name = r.username if r.username.isprintable() else ascii(r.username)
        print(f"{name:<20} {r.report.label:<12} "
              f"{'YES' if r.needs_action else '-':<7} "
              f"{', '.join(r.issues()) or '-'}")

    flagged = sum(r.needs_action for r in results)
    print(f"\n{len(results)} accounts audited: {flagged} need action, "
          f"{sum(r.report.breach.found for r in results)} compromised, "
          f"{sum(bool(r.reuse_group) for r in results)} reusing a password.")

    if args.output:
        audit.write_csv(results, args.output)
        print(f"Report written to {args.output} (no passwords included).")
    return 1 if flagged else 0


def cmd_hash(args: argparse.Namespace, words: CompromisedList) -> int:
    password = read_password(args.stdin)
    if not args.stdin and read_password(False, "Confirm password: ") != password:
        raise ValueError("Passwords do not match")
    print(hashing.hash_password(password, args.algorithm))
    return 0


def cmd_verify(args: argparse.Namespace, words: CompromisedList) -> int:
    record = args.record or input("Hash record: ")
    matched = hashing.verify_password(read_password(args.stdin), record)
    print("Password matches." if matched else "Password does NOT match.")
    return 0 if matched else 1


def cmd_demo(args: argparse.Namespace, words: CompromisedList) -> int:
    demo.run(words)
    return 0


def menu(parser: argparse.ArgumentParser, wordlist: str) -> int:
    options = {"1": ["check"], "2": ["hash"], "3": ["verify"],
               "4": ["demo"], "5": ["audit"]}
    while True:
        print("\nPassword Security and Audit Tool")
        print("  1) Check a password")
        print("  2) Hash a password")
        print("  3) Verify a password against a hash")
        print("  4) Hashing and salting demonstration")
        print("  5) Audit a CSV file of accounts")
        print("  q) Quit")
        choice = input("Choice: ").strip().lower()
        if choice == "q":
            return 0
        if choice not in options:
            print("Unknown choice.")
            continue
        argv = ["--wordlist", wordlist] + options[choice]
        if choice == "5":
            path = input("CSV file path: ").strip().strip('"')
            argv += ["--", path]
        run_command(parser.parse_args(argv))


def run_command(args: argparse.Namespace) -> int:
    """Run one command. Exit code 2 signals an error."""
    try:
        words = CompromisedList.load(args.wordlist)
        return args.handler(args, words)
    except (OSError, ValueError, UnicodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m password_tool",
        description="Password Security and Audit Tool. "
                    "Run with no command for an interactive menu.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--wordlist", default=str(DEFAULT_WORDLIST),
                        help="compromised password list, one per line")
    sub = parser.add_subparsers(dest="command")

    stdin_help = "read the password from the first line of standard input"

    check = sub.add_parser("check", help="evaluate a password")
    check.add_argument("--stdin", action="store_true", help=stdin_help)
    check.add_argument("--user-input", action="append", default=[], metavar="TEXT",
                       help="name, username or email to look for (repeatable)")
    check.set_defaults(handler=cmd_check)

    audit_cmd = sub.add_parser("audit", help="audit a username,password CSV file")
    audit_cmd.add_argument("file")
    audit_cmd.add_argument("--output", "-o", help="write findings to a CSV file")
    audit_cmd.set_defaults(handler=cmd_audit)

    hash_cmd = sub.add_parser("hash", help="create a salted password hash")
    hash_cmd.add_argument("--algorithm", choices=hashing.ALGORITHMS,
                          default="scrypt")
    hash_cmd.add_argument("--stdin", action="store_true", help=stdin_help)
    hash_cmd.set_defaults(handler=cmd_hash)

    verify = sub.add_parser("verify", help="verify a password against a hash")
    verify.add_argument("record", nargs="?",
                        help="hash record (use single quotes: it contains $)")
    verify.add_argument("--stdin", action="store_true", help=stdin_help)
    verify.set_defaults(handler=cmd_verify)

    demo_cmd = sub.add_parser("demo", help="show hashing and salting in action")
    demo_cmd.set_defaults(handler=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            return menu(parser, args.wordlist)
        return run_command(args)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return 130
