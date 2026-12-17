"""Supervised Level 1 Self-Healing proposal generator and bounded applier.

Zero third-party dependencies.
Enforces the 8 safety guardrails:
1. Instant kill switch: OFF_SWITCH file in <data_dir>/self-healing/ or SELF_HEAL_OFF=1.
2. Supervised mode by default (never edits live files unless --apply-lesson <ID> is explicitly passed).
3. Protected root surfaces (CLAUDE.md, AGENTS.md, GEMINI.md, SOUL.md, settings.json, .env) NEVER auto-apply
   unattended — they receive unified diff proposals in <data_dir>/self-healing/proposals/<ID>.patch.
4. Budget enforcement (R31): target file must stay <= 200 lines and <= 12,000 characters (HARD=0).
5. Bounded append/patch (R30): <= 20% line growth per edit, byte-exact backup before write, UTF-8 + fence balance check.
6. Reviewer gate (R5/R49): requires stage in ('validated', 'approved') and non-self reviewer_model.
7. Redaction gate: zero scan_text survivors on diff, rationale, and resulting target file.
8. Transcript quarantine (R18/R45): raw chats are never executed or read as routing instructions.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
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
import register_tool
import savepoint

MAX_LINES = 200
MAX_CHARS = 12000
MAX_GROWTH_RATIO = 0.20

PROTECTED_BASENAMES = {
    "claude.md",
    "agents.md",
    "gemini.md",
    "soul.md",
    "settings.json",
    "settings.local.json",
    ".mcp.json",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
}


def is_linked(p: Path) -> bool:
    return paths.is_reparse_or_link(p)


def verify_covering_savepoint(data_dir: Path, target: Path) -> str:
    """Verify a passed Gate B savepoint exists in <data_dir>/savepoints/ covering `target` (either backed up or recorded absent)."""
    sp_base = data_dir / "savepoints"
    if not sp_base.is_dir():
        raise PermissionError(
            f"Gate B violation: no savepoint exists in {sp_base}. Run `savepoint.py create` before applying live changes."
        )
    target_posix = target.resolve().as_posix()
    for sp_dir in sorted(sp_base.iterdir(), reverse=True):
        if not sp_dir.is_dir() or not (sp_dir / "savepoint_manifest.json").is_file():
            continue
        res_file = sp_dir / "restore_test_result.json"
        if not res_file.is_file():
            continue
        res = json.loads(res_file.read_text(encoding="utf-8"))
        if not res.get("passed") or res.get("mismatches") != 0:
            continue
        manifest = savepoint.load_verified_manifest(sp_dir)
        by_orig = {e["original_path"]: e for e in manifest.get("entries", [])}
        covered_absent = set(manifest.get("absent_before_rollout", []))
        if target_posix in by_orig:
            entry = by_orig[target_posix]
            blob_path = sp_dir / "files" / entry["blob_name"]
            if blob_path.is_file() and savepoint.sha256_bytes(blob_path.read_bytes()) == entry["sha256"]:
                return str(manifest["savepoint_id"])
        elif not target.exists() and target_posix in covered_absent:
            return str(manifest["savepoint_id"])
    raise PermissionError(
        f"Gate B violation: target '{target_posix}' is not covered by any verified Gate B savepoint. "
        f"Run `savepoint.py create --target \"{target_posix}\"` (or `--planned-new` for new files) first."
    )


def is_protected(target: Path) -> bool:
    name = target.name.lower()
    if name in PROTECTED_BASENAMES or name.startswith(".env") or "secret" in name or "auth" in name:
        return True
    return False


def fences_balanced(md_text: str) -> bool:
    fence_lines = [ln for ln in md_text.splitlines() if ln.lstrip().startswith("```")]
    return len(fence_lines) % 2 == 0


def check_budget_and_safety(proposed_text: str, original_text: str, terms_file: Path, allow_large_existing: bool = False) -> list[str]:
    errors: list[str] = []
    if "\x00" in proposed_text or "\ufffd" in proposed_text:
        errors.append("invalid_utf8_or_nul")
    if not fences_balanced(proposed_text):
        errors.append("unbalanced_markdown_fences")

    orig_lines = max(1, len(original_text.splitlines()))
    prop_lines = len(proposed_text.splitlines())
    if not allow_large_existing:
        if prop_lines > MAX_LINES:
            errors.append(f"line_budget_exceeded ({prop_lines} > {MAX_LINES})")
        if len(proposed_text) > MAX_CHARS:
            errors.append(f"char_budget_exceeded ({len(proposed_text)} > {MAX_CHARS})")

    added_lines = prop_lines - len(original_text.splitlines())
    if len(original_text.splitlines()) >= 15 and (added_lines / orig_lines) > MAX_GROWTH_RATIO:
        errors.append(f"growth_exceeds_20pct (+{added_lines} lines on {orig_lines})")

    hits = redact.scan_text(proposed_text, terms_file=terms_file)
    if sum(hits.values()) != 0:
        errors.append(f"redaction_survivors: {hits}")
    return errors


def format_lesson_bullet(row: dict[str, Any]) -> str:
    return f"- **{row['id']} ({row['title']}):** {row['lesson']}"


def build_proposal_for_row(data_dir: Path, row: dict[str, Any]) -> dict[str, Any]:
    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    sh_dir = data_dir / "self-healing"
    prop_dir = sh_dir / "proposals"
    prop_dir.mkdir(parents=True, exist_ok=True)

    if not row.get("target_files"):
        return {"id": row["id"], "status": "skipped_no_target"}

    target = Path(row["target_files"][0]).expanduser()
    bullet = format_lesson_bullet(row)

    if target.is_file() and not is_linked(target):
        orig = target.read_text(encoding="utf-8", errors="replace")
    else:
        orig = ""

    if row["id"] in orig or row["lesson"] in orig:
        return {"id": row["id"], "status": "already_present", "target": target.as_posix()}

    section_header = "## Learned Guardrails"
    if section_header in orig:
        proposed = orig.rstrip() + "\n" + bullet + "\n"
    elif orig:
        proposed = orig.rstrip() + f"\n\n{section_header}\n\n{bullet}\n"
    else:
        proposed = f"{section_header}\n\n{bullet}\n"

    budget_issues = check_budget_and_safety(proposed, orig, terms_file)
    diff_from = f"a/{register_tool.portable_path_str(target.as_posix())}"
    diff_to = f"b/{register_tool.portable_path_str(target.as_posix())}"
    diff_lines = list(
        difflib.unified_diff(
            orig.splitlines(keepends=True),
            proposed.splitlines(keepends=True),
            fromfile=diff_from,
            tofile=diff_to,
        )
    )
    header = [
        f"# Lesson Proposal: {row['id']} — {row['title']}\n",
        f"# Stage: {row['stage']} | Independence: {row['independence_status']} | Group: {row['root_cause_group']}\n",
        f"# Target: {register_tool.portable_path_str(target.as_posix())} (protected={is_protected(target)})\n",
        f"# Rationale: {row['what_happened']} -> {row['root_cause']}\n",
        f"# Verification Check: {row['verification_check']}\n",
        f"# Budget/Safety Checks: {'PASS' if not budget_issues else ', '.join(budget_issues)}\n",
        f"# How to Undo: python -I savepoint.py restore --id <savepoint_id>\n\n",
    ]
    patch_text = "".join(header + diff_lines)
    if sum(redact.scan_text(patch_text, terms_file=terms_file).values()) != 0:
        raise RuntimeError(f"Redaction gate blocked patch proposal for {row['id']}")

    safe_id = register_tool.validate_safe_id(row["id"], "lesson_id")
    prop_base = prop_dir.resolve()
    patch_path = (prop_base / f"{safe_id}.patch").resolve()
    if not patch_path.is_relative_to(prop_base):
        raise ValueError(f"Proposal path escaped proposals directory: {patch_path}")
    patch_path.write_text(patch_text, encoding="utf-8")
    return {
        "id": row["id"],
        "target": target.as_posix(),
        "protected": is_protected(target),
        "budget_issues": budget_issues,
        "patch_file": patch_path.as_posix(),
        "status": "blocked_by_budget" if budget_issues else "proposed",
    }


def apply_approved_lesson(data_dir: Path, lesson_id: str, force_protected: bool = False) -> dict[str, Any]:
    register_tool.validate_safe_id(lesson_id, "lesson_id")
    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    reg = register_tool.load_register(data_dir)
    row = next((r for r in reg["rows"] if r["id"] == lesson_id), None)
    if row is None:
        raise KeyError(f"Lesson {lesson_id} not found in register")
    if row["stage"] != "approved":
        raise ValueError(f"Gate A violation: lesson {lesson_id} must be in 'approved' stage before live application (current: {row['stage']})")
    if row["independence_status"] == "failed_self_review":
        raise ValueError(f"Lesson {lesson_id} failed reviewer independence")
    if not row["target_files"]:
        raise ValueError(f"Lesson {lesson_id} has no target_files")

    target = Path(row["target_files"][0]).expanduser()
    if is_linked(target):
        raise ValueError(f"Refusing linked target path: {target}")
    if is_protected(target) and not force_protected:
        raise PermissionError(
            f"{target} is a protected root instruction/config surface. "
            f"Obtain user approval and pass --user-approved-protected after creating a Gate B savepoint."
        )
    covering_sp = verify_covering_savepoint(data_dir, target)

    orig_bytes = target.read_bytes() if target.is_file() else b""
    orig_text = orig_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n")
    bullet = format_lesson_bullet(row)
    if row["id"] in orig_text:
        return {"id": lesson_id, "status": "already_applied", "target": target.as_posix()}

    section_header = "## Learned Guardrails"
    if section_header in orig_text:
        proposed = orig_text.rstrip() + "\n" + bullet + "\n"
    elif orig_text:
        proposed = orig_text.rstrip() + f"\n\n{section_header}\n\n{bullet}\n"
    else:
        proposed = f"{section_header}\n\n{bullet}\n"

    issues = check_budget_and_safety(proposed, orig_text, terms_file)
    if issues:
        raise ValueError(f"Guardrail check blocked edit to {target}: {issues}")

    # Backup pre-edit bytes
    bkp_dir = (data_dir / "self-healing" / "backups").resolve()
    bkp_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bkp_path = (bkp_dir / f"{lesson_id}_{stamp}_{target.name}.bak").resolve()
    if not bkp_path.is_relative_to(bkp_dir):
        raise ValueError("Backup path escaped backup directory")
    bkp_path.write_bytes(orig_bytes)

    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False, mode="wb") as f:
        tmp = Path(f.name)
        f.write(proposed.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    try:
        tmp.replace(target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    # Post-write verification
    written = target.read_bytes().decode("utf-8")
    if written != proposed or not fences_balanced(written):
        target.write_bytes(orig_bytes)
        raise RuntimeError("Post-write verification failed; restored backup bytes")

    check_dt = datetime.now(timezone.utc).date().isoformat()
    register_tool.promote_row(
        data_dir,
        lesson_id=lesson_id,
        stage="applied",
        derived_places=[target.as_posix()],
        result=f"Applied {check_dt}; backup={bkp_path.name}",
    )
    return {
        "id": lesson_id,
        "status": "applied",
        "savepoint_verified": covering_sp,
        "target": target.as_posix(),
        "backup": bkp_path.as_posix(),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--supervised", action="store_true", help="Generate unified diff proposals for validated/approved lessons without touching live files")
    ap.add_argument("--apply-lesson", default=None, help="Apply one specific approved lesson ID with atomic backup & budget checks")
    ap.add_argument("--user-approved-protected", action="store_true", help="Confirm explicit user sign-off for a protected root instruction file")
    ap.add_argument("--data-dir", type=Path, default=None)
    args = ap.parse_args()

    data_dir, _ = paths.load_or_init_config(data_dir=args.data_dir)
    sh_dir = data_dir / "self-healing"

    if os.environ.get("SELF_HEAL_OFF") == "1" or (sh_dir / "OFF_SWITCH").exists():
        print(json.dumps({"status": "halted_by_off_switch", "data_dir": data_dir.as_posix()}))
        sys.exit(0)

    if args.supervised:
        reg = register_tool.load_register(data_dir)
        eligible = [r for r in reg["rows"] if r["stage"] in ("validated", "approved")]
        proposals = [build_proposal_for_row(data_dir, r) for r in eligible]
        out = {
            "mode": "supervised_proposals_only",
            "eligible_lessons": len(eligible),
            "proposals": proposals,
        }
        print(json.dumps(out, indent=2))
        return

    if args.apply_lesson:
        res = apply_approved_lesson(
            data_dir,
            lesson_id=args.apply_lesson,
            force_protected=args.user_approved_protected,
        )
        print(json.dumps(res, indent=2))
        return

    ap.print_help()


if __name__ == "__main__":
    main()
