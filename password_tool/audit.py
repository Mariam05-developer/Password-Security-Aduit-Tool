"""Audit many accounts at once from a CSV file with username,password columns."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from .compromised import CompromisedList
from .strength import Report, evaluate


@dataclass
class AccountResult:
    username: str
    report: Report
    reuse_group: int = 0  # 0 = password not shared with another account

    def issues(self) -> list[str]:
        found = []
        if self.report.breach.found:
            found.append("compromised")
        if self.reuse_group:
            found.append(f"reused (group {self.reuse_group})")
        found.extend(sorted({m.kind for m in self.report.matches}))
        if self.report.length < 8:
            found.append("too short")
        return found

    @property
    def needs_action(self) -> bool:
        return bool(self.report.breach.found or self.reuse_group
                    or self.report.score < 2)


def read_accounts(path: str | Path) -> list[tuple[str, str]]:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not {"username", "password"} <= set(reader.fieldnames or []):
            raise ValueError("CSV needs a header row with 'username' and 'password'")
        accounts = []
        for row in reader:
            if row["password"] is None:
                raise ValueError(f"Line {reader.line_num} has no password field")
            accounts.append((row["username"], row["password"]))
        return accounts


def audit(accounts: list[tuple[str, str]],
          words: CompromisedList) -> list[AccountResult]:
    owners: dict[str, int] = {}
    for _, password in accounts:
        owners[password] = owners.get(password, 0) + 1

    groups: dict[str, int] = {}
    results = []
    for username, password in accounts:
        group = 0
        if owners[password] > 1:
            group = groups.setdefault(password, len(groups) + 1)
        report = evaluate(password, words, user_inputs=[username])
        results.append(AccountResult(username, report, group))
    return results


def write_csv(results: list[AccountResult], path: str | Path) -> None:
    """Export findings. Passwords are never written."""
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["username", "score", "rating", "needs_action", "issues"])
        for r in results:
            writer.writerow([
                _spreadsheet_safe(r.username), r.report.score, r.report.label,
                "yes" if r.needs_action else "no", "; ".join(r.issues()),
            ])


def _spreadsheet_safe(value: str) -> str:
    """Stop spreadsheet programs from running a cell as a formula."""
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value
