"""Lessons Register manager, validator, and Markdown compiler for agent-lessons-learned.

Zero third-party dependencies.
- Enforces the 5-stage lifecycle: candidate -> validated -> approved -> applied -> verified | revoked
- Validates Root-Cause Groups G1-G10, redaction cleanliness, concrete target_files,
  disprovable verification_check, and reviewer independence (cross-family when available,
  or explicitly tagged 'same_family_provisional' when single-provider).
- Supports adding candidates from JSON, promoting stages, querying by keyword/stage/group,
  and exporting a clean Markdown Lessons Register table.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths
import redact

STAGES = ("candidate", "validated", "approved", "applied", "verified", "revoked")
TYPES = ("change", "stop", "keep")
PRIORITIES = ("high", "medium", "low")
GROUPS = {f"G{i}" for i in range(1, 11)}
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def validate_safe_id(val: str, kind: str = "lesson_id") -> str:
    if (
        not isinstance(val, str)
        or not SAFE_ID_RE.fullmatch(val)
        or val.endswith(".")
        or ".." in val
        or val.split(".")[0].upper() in WINDOWS_RESERVED
    ):
        raise ValueError(f"Unsafe or invalid {kind} '{val}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,47}}$ with no trailing dot, '..', or reserved names")
    return val

GROUP_NAMES = {
    "G1": "Context overload (long/crowded prompts or descriptions)",
    "G2": "Erosion by self-rewriting (wholesale prompt rewrites losing specifics)",
    "G3": "Poisoned memory (stale or false notes persisting across sessions)",
    "G4": "State reused beyond its conditions (rule applied outside valid scope)",
    "G5": "Biased judge (model approving its own unverified output)",
    "G6": "Optimizing the measured target (passing proxy check while missing goal)",
    "G7": "Lessons not captured, found, or applied (short retention or dead report)",
    "G8": "Shared harness, hook, or skill defect (broken YAML, bad path, script bug)",
    "G9": "Premature closure (claiming done on user thanks or before artifact check)",
    "G10": "Unsupported status claim (reporting active/visible/fixed without observation)",
}

REQUIRED_FIELDS = [
    "id",
    "title",
    "lesson",
    "type",
    "priority",
    "date_recorded",
    "source_type",
    "source_session_or_path",
    "excerpt_file",
    "what_happened",
    "root_cause",
    "root_cause_group",
    "owner",
    "author_model",
    "reviewer_model",
    "independence_status",
    "stage",
    "proposed_change",
    "target_files",
    "derived_places",
    "verification_check",
    "check_date",
    "result",
]


def model_family(model_name: str | None) -> str | None:
    if not model_name:
        return None
    m = model_name.casefold().strip()
    if any(k in m for k in ("claude", "anthropic", "sonnet", "opus", "haiku")):
        return "anthropic"
    if any(k in m for k in ("gpt", "openai", "codex", "o1", "o3", "o4")):
        return "openai"
    if any(k in m for k in ("gemini", "google", "gemma")):
        return "google"
    if any(k in m for k in ("llama", "meta", "qwen", "deepseek", "mistral")):
        return m.split("-")[0].split("/")[0]
    return "other"


def compute_independence(author_model: str | None, reviewer_model: str | None) -> str:
    if not reviewer_model:
        return "unreviewed"
    af = model_family(author_model)
    rf = model_family(reviewer_model)
    if af and rf and af != rf and "other" not in (af, rf):
        return f"cross_family_verified ({af} -> {rf})"
    if author_model.strip().casefold() != reviewer_model.strip().casefold():
        return f"same_family_provisional ({af or 'unknown'})"
    return "failed_self_review"


def portable_path_str(p: str) -> str:
    return paths.portable_path_str(p)


def register_path(data_dir: Path) -> Path:
    return data_dir / "index" / "lessons_register.json"


def load_register(data_dir: Path) -> dict[str, Any]:
    p = register_path(data_dir)
    if not p.is_file():
        return {"schema_version": 1, "updated_utc": datetime.now(timezone.utc).isoformat(), "rows": []}
    return json.loads(p.read_text(encoding="utf-8"))


def save_register(data_dir: Path, reg: dict[str, Any]) -> Path:
    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    reg["updated_utc"] = datetime.now(timezone.utc).isoformat()
    payload = json.dumps(reg, indent=2, ensure_ascii=False) + "\n"
    hits = redact.scan_text(payload, terms_file=terms_file)
    if sum(hits.values()) != 0:
        raise ValueError(f"Redaction gate blocked register write; sensitive tokens detected: {hits}")

    p = register_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False, mode="w", encoding="utf-8") as f:
        tmp = Path(f.name)
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    try:
        tmp.replace(p)
    finally:
        tmp.unlink(missing_ok=True)
    return p


def normalize_and_validate_row(raw: dict[str, Any], terms_file: Path | None = None) -> dict[str, Any]:
    row = dict(raw)
    row.setdefault("date_recorded", date.today().isoformat())
    row.setdefault("owner", "user")
    row.setdefault("reviewer_model", None)
    row.setdefault("stage", "candidate")
    row.setdefault("target_files", [])
    row.setdefault("derived_places", [])
    row.setdefault("check_date", None)
    row.setdefault("result", None)
    row["independence_status"] = compute_independence(row.get("author_model"), row.get("reviewer_model"))

    missing = [f for f in REQUIRED_FIELDS if f not in row]
    if missing:
        raise ValueError(f"Row {row.get('id')} missing required fields: {missing}")

    if row["type"] not in TYPES:
        raise ValueError(f"Invalid type {row['type']} in {row['id']}; expected {TYPES}")
    if row["priority"] not in PRIORITIES:
        raise ValueError(f"Invalid priority {row['priority']} in {row['id']}; expected {PRIORITIES}")
    if row["stage"] not in STAGES:
        raise ValueError(f"Invalid stage {row['stage']} in {row['id']}; expected {STAGES}")
    if row["root_cause_group"] not in GROUPS:
        raise ValueError(f"Invalid root_cause_group {row['root_cause_group']} in {row['id']}; expected G1..G10")
    if not isinstance(row["target_files"], list) or not isinstance(row["derived_places"], list):
        raise ValueError(f"target_files and derived_places must be lists in {row['id']}")
    row["target_files"] = [portable_path_str(str(x)) for x in row["target_files"]]
    row["derived_places"] = [portable_path_str(str(x)) for x in row["derived_places"]]
    if isinstance(row.get("excerpt_file"), str):
        row["excerpt_file"] = portable_path_str(row["excerpt_file"])
    if isinstance(row.get("source_session_or_path"), str):
        row["source_session_or_path"] = portable_path_str(row["source_session_or_path"])

    for str_field in ("id", "title", "lesson", "what_happened", "root_cause", "proposed_change", "verification_check", "author_model"):
        if not isinstance(row.get(str_field), str) or not row[str_field].strip():
            raise ValueError(f"Field '{str_field}' must be a non-empty string in {row.get('id')}")
    validate_safe_id(row["id"], "lesson_id")

    if row["stage"] in ("validated", "approved", "applied", "verified"):
        if not row.get("reviewer_model"):
            raise ValueError(f"Row {row['id']} cannot enter '{row['stage']}' without a reviewer_model")
        if row["independence_status"] == "failed_self_review":
            raise ValueError(f"Row {row['id']} failed independence: author_model and reviewer_model are identical")
        if not row["target_files"]:
            raise ValueError(f"Row {row['id']} in stage '{row['stage']}' requires concrete target_files")

    cleaned_json, hits = redact.redact_text(json.dumps(row, ensure_ascii=False), terms_file=terms_file)
    if sum(hits.values()) != 0:
        row = json.loads(cleaned_json)
    if sum(redact.scan_text(json.dumps(row, ensure_ascii=False), terms_file=terms_file).values()) != 0:
        raise ValueError(f"Redaction gate failed on row {row['id']}")
    return {k: row[k] for k in REQUIRED_FIELDS}


def upsert_rows(data_dir: Path, incoming: list[dict[str, Any]]) -> dict[str, Any]:
    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    reg = load_register(data_dir)
    by_id = {r["id"]: i for i, r in enumerate(reg["rows"])}
    added = 0
    updated = 0
    for item in incoming:
        valid_row = normalize_and_validate_row(item, terms_file=terms_file)
        rid = valid_row["id"]
        if rid in by_id:
            reg["rows"][by_id[rid]] = valid_row
            updated += 1
        else:
            by_id[rid] = len(reg["rows"])
            reg["rows"].append(valid_row)
            added += 1
    save_register(data_dir, reg)
    return {"added": added, "updated": updated, "total": len(reg["rows"])}


def promote_row(
    data_dir: Path,
    lesson_id: str,
    stage: str,
    reviewer_model: str | None = None,
    derived_places: list[str] | None = None,
    check_date: str | None = None,
    result: str | None = None,
) -> dict[str, Any]:
    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    reg = load_register(data_dir)
    for idx, r in enumerate(reg["rows"]):
        if r["id"] == lesson_id:
            cand = dict(r)
            cand["stage"] = stage
            if reviewer_model:
                cand["reviewer_model"] = reviewer_model
            if derived_places is not None:
                cand["derived_places"] = sorted(set(cand.get("derived_places", []) + derived_places))
            if check_date:
                cand["check_date"] = check_date
            if result:
                cand["result"] = result
            valid = normalize_and_validate_row(cand, terms_file=terms_file)
            reg["rows"][idx] = valid
            save_register(data_dir, reg)
            return valid
    raise KeyError(f"Lesson ID not found: {lesson_id}")


def export_markdown(data_dir: Path, out_md: Path) -> Path:
    reg = load_register(data_dir)
    rows = reg["rows"]

    def esc(val: Any) -> str:
        return str(val if val is not None else "—").replace("|", "&#124;").replace("\n", " ")

    lines = [
        "# Lessons Register",
        "",
        f"Updated: `{reg['updated_utc']}` | Total lessons: **{len(rows)}**",
        "",
        "| ID | Stage | Type | Priority | Group | Title & Lesson | Target / Derived Places | Independence | Verification Check | Check Date | Result |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        places = ", ".join(r["derived_places"] or r["target_files"]) or "—"
        lines.append(
            f"| `{esc(r['id'])}` | `{esc(r['stage'])}` | `{esc(r['type'])}` | `{esc(r['priority'])}` | `{esc(r['root_cause_group'])}` "
            f"| **{esc(r['title'])}** — {esc(r['lesson'])} | `{esc(places)}` | `{esc(r['independence_status'])}` "
            f"| {esc(r['verification_check'])} | `{esc(r['check_date'])}` | {esc(r['result'])} |"
        )
    content = "\n".join(lines) + "\n"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(content, encoding="utf-8")
    return out_md


def query_rows(
    data_dir: Path,
    text: str | None = None,
    stage: str | None = None,
    group: str | None = None,
) -> list[dict[str, Any]]:
    reg = load_register(data_dir)
    out = []
    for r in reg["rows"]:
        if stage and r["stage"] != stage:
            continue
        if group and r["root_cause_group"] != group:
            continue
        if text:
            blob = json.dumps(r, ensure_ascii=False).casefold()
            if text.casefold() not in blob:
                continue
        out.append(r)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("upsert", help="Add or update lesson rows from a JSON file (list or {'rows': [...]})")
    p_add.add_argument("json_file", type=Path)
    p_add.add_argument("--data-dir", type=Path, default=None)

    p_prom = sub.add_parser("promote", help="Advance a lesson's lifecycle stage with validation checks")
    p_prom.add_argument("--id", required=True)
    p_prom.add_argument("--stage", choices=STAGES, required=True)
    p_prom.add_argument("--reviewer-model", default=None)
    p_prom.add_argument("--derived-place", action="append", default=None)
    p_prom.add_argument("--check-date", default=None)
    p_prom.add_argument("--result", default=None)
    p_prom.add_argument("--data-dir", type=Path, default=None)

    p_q = sub.add_parser("query", help="Query lessons in the register")
    p_q.add_argument("--text", default=None)
    p_q.add_argument("--stage", choices=STAGES, default=None)
    p_q.add_argument("--group", default=None)
    p_q.add_argument("--data-dir", type=Path, default=None)

    p_exp = sub.add_parser("export-md", help="Export the Lessons Register as a clean Markdown table")
    p_exp.add_argument("--out", type=Path, required=True)
    p_exp.add_argument("--data-dir", type=Path, default=None)

    args = ap.parse_args()
    data_dir, _ = paths.load_or_init_config(data_dir=args.data_dir)

    if args.cmd == "upsert":
        payload = json.loads(args.json_file.read_text(encoding="utf-8"))
        rows = payload["rows"] if isinstance(payload, dict) and "rows" in payload else payload
        if isinstance(rows, dict):
            rows = [rows]
        print(json.dumps(upsert_rows(data_dir, rows), indent=2))
    elif args.cmd == "promote":
        res = promote_row(
            data_dir,
            lesson_id=args.id,
            stage=args.stage,
            reviewer_model=args.reviewer_model,
            derived_places=args.derived_place,
            check_date=args.check_date,
            result=args.result,
        )
        print(json.dumps(res, indent=2))
    elif args.cmd == "query":
        print(json.dumps(query_rows(data_dir, text=args.text, stage=args.stage, group=args.group), indent=2))
    elif args.cmd == "export-md":
        out_path = export_markdown(data_dir, args.out)
        print(json.dumps({"exported": out_path.as_posix()}))


if __name__ == "__main__":
    main()
