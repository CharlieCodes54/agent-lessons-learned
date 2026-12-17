"""Local pattern-based text redaction and 65-canary leak gate for agent-lessons-learned.

Zero third-party dependencies. No network calls.
Pattern-based redaction covering common API keys, PEM keys, bearer tokens, secret
assignments (>=4 chars), SSN/EIN/passport/DL, financial amounts and Luhn-valid
payment cards, emails, phone numbers, OS user home paths (/Users/<user>, /home/<user>,
C:\\Users\\<user>), and optional user custom terms in custom_redact_terms.txt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths

CATEGORIES = ("secret", "gov_id", "finance", "pii")

SECRET = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    r"|sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{35,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{15,}|pk_\d+_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|pplx-[A-Za-z0-9]{20,}"
    r"|sk-or-v1-[A-Za-z0-9]{20,}|(?i:Bearer)\s+[A-Za-z0-9._~+/=-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s]+"
)
ASSIGN = re.compile(
    r"""\b[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)["']?\s*[:=]\s*"""
    r"""(?:"[^"\r\n]{4,}"|'[^'\r\n]{4,}'|["']?[^\s"',;]{4,})""",
    re.I,
)
GOV = re.compile(
    r"(?<!\d{4}-)\b\d{3}-\d{2}-\d{4}\b"
    r"|(?i:\b(?:SSN|Social Security)[^0-9\n]{0,15}\d{9}\b"
    r"|\b(?:EIN|Tax\s*ID|FEIN)[^0-9\n]{0,15}\d{2}-\d{7}\b"
    r"|\b(?:passport|driver'?s?\s*licen[sc]e|DL#)\s*(?:no\.?|number|#)?\s*:?\s*[A-Z0-9-]{6,12}\b)"
    r"|\bA-?\d{8,9}\b"
)
FINANCE = re.compile(
    r"\$\s?(?:\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+\.\d{2}|\d{2,})\b"
    r"|\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\s*(?:USD|dollars)\b"
    r"|\b(?:routing|account|acct|iban)\s*(?:no\.?|number|#)?\s*:?\s*\d{6,17}\b",
    re.I,
)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")
USER_PATH = re.compile(
    r"(?:[A-Za-z]:[/\\]+Users[/\\]+(?!(?:Public|Default)\b)[A-Za-z0-9._~-]+)"
    r"|(?:/Users/(?!Shared\b)[A-Za-z0-9._~-]+)"
    r"|(?:/home/[A-Za-z0-9._~-]+)"
)
UUID = re.compile(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b")
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
PREFIX = re.compile(r"(?:3[47]|4|5[1-5]|6011)")


def is_card(value: str) -> bool:
    digits = value.replace("-", "").replace(" ", "")
    if digits == value and not (len(digits) in (15, 16) and PREFIX.match(digits)):
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        n = int(digit) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def load_custom_pattern(terms_file: Path | None = None) -> re.Pattern[str] | None:
    if terms_file is None:
        terms_file = paths.default_data_home() / "index" / "custom_redact_terms.txt"
    try:
        lines = terms_file.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return None
    terms = sorted({s.strip() for s in lines if s.strip() and not s.strip().startswith("#")}, key=lambda s: (-len(s), s))
    if terms:
        return re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, terms)) + r")(?!\w)", re.I)
    return None


def matches(text: str, custom_re: re.Pattern[str] | None = None) -> Iterator[tuple[int, int, str, str]]:
    numeric = UUID.sub(lambda m: "_" * len(m[0]), text)
    for category, rule, source in [
        ("secret", SECRET, text),
        ("secret", ASSIGN, text),
        ("gov_id", GOV, numeric),
        ("finance", FINANCE, numeric),
        ("pii", EMAIL, text),
        ("pii", PHONE, numeric),
        ("pii", USER_PATH, text),
    ]:
        for m in rule.finditer(source):
            yield m.start(), m.end(), category, category.upper()
    for m in CARD.finditer(numeric):
        if is_card(m[0]):
            yield m.start(), m.end(), "finance", "FINANCE"
    if custom_re is not None:
        for m in custom_re.finditer(text):
            yield m.start(), m.end(), "pii", "NAME"


def regions(text: str, custom_re: re.Pattern[str] | None = None) -> Iterator[tuple[int, int, str, str]]:
    end = -1
    start = 0
    kind = ""
    marker = ""
    for left, right, category, label in sorted(matches(text, custom_re), key=lambda x: (x[0], -x[1])):
        if left < end:
            end = max(end, right)
            continue
        if end >= 0:
            yield start, end, kind, marker
        start, end, kind, marker = left, right, category, label
    if end >= 0:
        yield start, end, kind, marker


def redact_text(text: str, terms_file: Path | None = None, custom_re: re.Pattern[str] | None = None) -> tuple[str, dict[str, int]]:
    if custom_re is None:
        custom_re = load_custom_pattern(terms_file)
    counts = dict.fromkeys(CATEGORIES, 0)
    parts: list[str] = []
    pos = 0
    for start, end, category, label in regions(text, custom_re):
        counts[category] += 1
        parts.extend((text[pos:start], f"[REDACTED_{label}]"))
        pos = end
    parts.append(text[pos:])
    return "".join(parts), counts


def scan_text(text: str, terms_file: Path | None = None, custom_re: re.Pattern[str] | None = None) -> dict[str, int]:
    if custom_re is None:
        custom_re = load_custom_pattern(terms_file)
    counts = dict.fromkeys(CATEGORIES, 0)
    for _, _, category, _ in regions(text, custom_re):
        counts[category] += 1
    return counts


PAYLOAD = "SyntheticExample0123456789"
CANARIES: dict[str, list[str]] = {
    "secret": [
        prefix + PAYLOAD
        for prefix in (
            "sk-ant-", "sk-", "sk-proj-", "sk-svcacct-", "ghp_", "gho_", "ghu_", "ghs_",
            "ghr_", "github_pat_", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "pk_12345_",
            "sk_live_", "rk_live_", "sk_test_", "rk_test_", "pplx-", "sk-or-v1-",
        )
    ] + [
        "AIza" + "A" * 35,
        "AKIA1234567890ABCDEF",
        "Bearer " + PAYLOAD,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SyntheticSignature12345",
        "postgres://dbuser:SuperSecretPass99@db.internal.local:5432/prod",
        "OPENAI_API_KEY=super_secret_value_12345",
        'WEBHOOK_SECRET: "another_secret_token_98765"',
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
    ],
    "gov_id": [
        "123-45-6789",
        "SSN: 123456789",
        "Social Security 987654321",
        "EIN 12-3456789",
        "Tax ID: 98-7654321",
        "FEIN 45-6789012",
        "Passport No: X12345678",
        "Driver's License: D123-4567-8901",
        "DL# A9876543",
        "A-123456789",
    ],
    "finance": [
        "$42",
        "$1,250.00",
        "$99.95",
        "12,500 USD",
        "4,000.50 dollars",
        "Routing number: 021000021",
        "Account # 123456789012",
        "IBAN: 12345678901234",
        "4111 1111 1111 1111",
        "5500-0000-0000-0004",
        "378282246310005",
        "6011111111111117",
    ],
    "pii": [
        "alice.developer@example.com",
        "ops+alerts@sub.company.org",
        "(415) 555-0199",
        "415-555-0142",
        "+1 212.555.0188",
        "800 555 0177",
        "JaneTestCanaryPerson",
        "AcmeConfidentialClient",
        "742EvergreenCanary Ter",
        "ProjectNightingaleCode",
        "/Users/janedoe",
        "/home/devuser99",
        r"C:\Users\AliceDev",
    ],
}
SAFE_TOKENS = [
    "a6861491-6228-4f71-89d2-a4120c23d615",
    "2026-12-14T00:54:00Z",
    "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "Python 3.12.4 exit_code=0 line 145",
    "commit 963dc17 on branch main",
]


def canary_test(log_path: Path | None = None) -> dict[str, object]:
    custom_re = re.compile(
        r"(?<!\w)(?:JaneTestCanaryPerson|AcmeConfidentialClient|742EvergreenCanary Ter|ProjectNightingaleCode)(?!\w)",
        re.I,
    )
    total = 0
    caught = 0
    survivors = 0
    by_cat: dict[str, dict[str, int]] = {}
    for cat, items in CANARIES.items():
        cat_caught = 0
        for item in items:
            total += 1
            sample = f"Context before {item} context after."
            cleaned, _ = redact_text(sample, custom_re=custom_re)
            rem = scan_text(cleaned, custom_re=custom_re)
            if item not in cleaned and sum(rem.values()) == 0:
                caught += 1
                cat_caught += 1
            else:
                survivors += 1
        by_cat[cat] = {"planted": len(items), "caught": cat_caught}

    false_positives = 0
    for safe in SAFE_TOKENS:
        cleaned, hits = redact_text(safe, custom_re=custom_re)
        if cleaned != safe or sum(hits.values()) != 0:
            false_positives += 1

    code_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report: dict[str, object] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_canaries": total,
        "caught": caught,
        "survivors": survivors,
        "safe_token_false_positives": false_positives,
        "categories": by_cat,
        "code_sha256": code_sha,
        "passed": survivors == 0 and false_positives == 0 and caught == total,
    }
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--canary-test", action="store_true", help="Run 62-canary self-test and exit nonzero on any leak")
    ap.add_argument("--scan-file", type=Path, help="Scan a UTF-8 file and print category hit counts (never content)")
    ap.add_argument("--redact-file", type=Path, help="Redact a UTF-8 file to --out")
    ap.add_argument("--out", type=Path, help="Destination path for --redact-file")
    ap.add_argument("--data-dir", type=Path, default=None, help="Override data directory")
    args = ap.parse_args()

    data_home = args.data_dir.expanduser().resolve() if args.data_dir else paths.default_data_home()
    terms_file = data_home / "index" / "custom_redact_terms.txt"

    if args.canary_test:
        res = canary_test(data_home / "index" / "redaction_canary_log.json")
        print(json.dumps(res, indent=2))
        sys.exit(0 if res["passed"] else 1)

    if args.scan_file:
        text = args.scan_file.read_text(encoding="utf-8", errors="replace")
        counts = scan_text(text, terms_file=terms_file)
        print(json.dumps({"file": args.scan_file.as_posix(), "hits": counts, "clean": sum(counts.values()) == 0}))
        sys.exit(0 if sum(counts.values()) == 0 else 2)

    if args.redact_file:
        if not args.out:
            ap.error("--redact-file requires --out")
        text = args.redact_file.read_text(encoding="utf-8", errors="replace")
        cleaned, counts = redact_text(text, terms_file=terms_file)
        rem = scan_text(cleaned, terms_file=terms_file)
        if sum(rem.values()) != 0:
            raise RuntimeError(f"Redaction verification failed with remaining hits: {rem}")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(cleaned, encoding="utf-8")
        print(json.dumps({"redacted": counts, "survivors": 0, "out": args.out.as_posix()}))
        return

    ap.print_help()


if __name__ == "__main__":
    main()
