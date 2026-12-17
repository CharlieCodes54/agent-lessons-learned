"""Standalone & bundled 30-day rolling portfolio review for AI agent chat histories.

Zero third-party dependencies. Mac / Windows / Linux agnostic.
Works standalone (auto-syncing and indexing local chat histories if needed) OR on top
of an existing agent-lessons-learned archive.

- Hashes every indexed session's ordered redacted turns into reviewed_sessions_ledger.json.
- Reviews ONLY new or grown sessions since the last checkpoint.
- Flags unreviewed sessions aged >= 45 days (retention_warning_45d) before a 60-day sweep.
- Suppresses duplicate imported mirror sessions for health statistics while keeping ledger hashes.
- Detects cross-project recurring user corrections (R27) and shared tooling error clusters (G8).
- Emits redacted Markdown report + staged candidate lessons JSON without touching live instructions.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import csv
from datetime import date, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Any

sys.dont_write_bytecode = True

# Locate core helpers whether installed standalone (bundled in ./lib or ./scripts) or beside lessons-learned
HERE = Path(__file__).resolve().parent
for candidate_dir in (HERE, HERE.parent.parent / "lessons-learned" / "scripts"):
    if (candidate_dir / "redact.py").is_file():
        sys.path.insert(0, str(candidate_dir))
        break

import archive_sync
import history_index
import paths
import redact

CORRECTION_RE = re.compile(
    r"\b(i told you|why did you|not what i|i said|still not working|same issue|you missed|you forgot|like i asked|try again)\b",
    re.I,
)
ERROR_RE = re.compile(r":error\b|:exit=(?!0\b)-?\d+", re.I)


def dump_json(val: Any) -> str:
    return json.dumps(val, ensure_ascii=False, indent=2) + "\n"


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf-8") as f:
        tmp = Path(f.name)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def days_since(iso_ts: str | None, today: date) -> int | None:
    if not iso_ts:
        return None
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00")).date()
        return (today - dt).days
    except ValueError:
        return None


def snapshot_index(data_dir: Path) -> tuple[Counter[str], list[dict[str, Any]]]:
    manifest_csv = data_dir / "manifest.csv"
    files_by_source: Counter[str] = Counter()
    if manifest_csv.is_file():
        with manifest_csv.open("r", encoding="utf-8-sig", newline="") as f:
            files_by_source.update(r["source"] for r in csv.DictReader(f))

    db_path = data_dir / "index" / "history_search.sqlite"
    if not db_path.is_file():
        raise FileNotFoundError(f"Search index missing at {db_path}. Run with --refresh first.")

    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        sessions: dict[tuple[str, str], dict[str, Any]] = {}
        for r in db.execute("SELECT * FROM sessions ORDER BY source, session_id"):
            d = dict(r)
            d.update(
                errors=0,
                cues=Counter(),
                folder=(d.get("project_folder") or "").replace("\\", "/").rstrip("/").casefold(),
            )
            sessions[(d["source"], d["session_id"])] = d

        hashes = {k: hashlib.sha256() for k in sessions}
        counts: Counter[tuple[str, str]] = Counter()

        sql = """
            SELECT source, session_id, msg_id, role, timestamp_utc, content_redacted, tool_summary, excluded
            FROM messages ORDER BY source, session_id, rowid
        """
        for m in db.execute(sql):
            skey = (m["source"], m["session_id"])
            sess = sessions.get(skey)
            if sess is None:
                continue
            counts[skey] += 1
            tup = (
                m["session_id"],
                m["msg_id"],
                m["role"],
                m["timestamp_utc"],
                m["content_redacted"],
                m["tool_summary"],
                m["excluded"],
            )
            hashes[skey].update((json.dumps(tup, separators=(",", ":")) + "\n").encode("utf-8"))
            if m["excluded"] or sess["excluded"]:
                continue
            if m["role"] == "user":
                cues_hit = set(CORRECTION_RE.findall((m["content_redacted"] or "").lower()))
                sess["cues"].update(cues_hit)
            if ERROR_RE.search(m["tool_summary"] or ""):
                sess["errors"] += 1

        for skey, sess in sessions.items():
            if counts[skey] != sess["msg_count"]:
                raise ValueError(f"Message count mismatch for {skey}: {counts[skey]} vs {sess['msg_count']}")
            sess["content_sha256"] = hashes[skey].hexdigest()

    return files_by_source, list(sessions.values())


def run_review(
    data_dir: Path,
    reports_dir: Path | None = None,
    today: date | None = None,
    author_model: str = "portfolio-detector",
) -> dict[str, Any]:
    today = today or date.today()
    index_dir = data_dir / "index"
    reports_dir = reports_dir or (data_dir / "reports")
    terms_file = index_dir / "custom_redact_terms.txt"

    ledger_path = index_dir / "reviewed_sessions_ledger.json"
    old_rows: list[dict[str, Any]] = json.loads(ledger_path.read_text(encoding="utf-8")) if ledger_path.is_file() else []
    key_fn = lambda r: (r["source"], r["session_id"])
    known = {key_fn(r): r for r in old_rows}

    files_by_source, sessions = snapshot_index(data_dir)
    pending = [
        r
        for r in sessions
        if known.get(key_fn(r), {}).get("content_sha256") != r["content_sha256"]
        or (known.get(key_fn(r), {}).get("result") == "excluded") != bool(r["excluded"])
    ]
    if not pending:
        return {"reviewed": 0, "ledger_total": len(old_rows), "status": "no_new_or_changed_sessions"}

    run_num = 1 + max(
        (int(str(r.get("review_run_id", "portfolio-0")).split("-")[-1]) for r in old_rows),
        default=0,
    )
    report_path = reports_dir / f"Portfolio_Review_{run_num}_{today.isoformat()}.md"
    stage_path = index_dir / f"portfolio_run{run_num}_candidates.json"

    warnings_45d = [r for r in pending if not r["excluded"] and (days_since(r["first_ts"], today) or 0) >= 45]
    eligible = [r for r in sessions if not r["excluded"]]

    # Suppress imported mirror threads (e.g. T3 import:claudeAgent:<uuid>) when original transcript is present
    claude_originals = {r["session_id"] for r in eligible if "claude" in r["source"] and not r["source"].endswith("-prompts")}
    import_prefix = "import:claudeAgent:"
    facts = [
        r
        for r in eligible
        if not (
            r["source"] == "t3-threads"
            and r["session_id"].startswith(import_prefix)
            and r["session_id"][len(import_prefix) :] in claude_originals
        )
    ]

    folders: dict[str, list[dict[str, Any]]] = defaultdict(list)
    cue_folders: dict[str, set[str]] = defaultdict(set)
    for r in facts:
        if r["folder"]:
            folders[r["folder"]].append(r)
            for cue in r["cues"]:
                cue_folders[cue].add(r["folder"])

    repeated_cues = {cue: len(fset) for cue, fset in cue_folders.items() if len(fset) >= 2}

    active = waiting = friction = 0
    for grp in folders.values():
        latest = max(grp, key=lambda x: x["last_ts"] or "")
        age_d = days_since(latest["last_ts"], today)
        active += (age_d if age_d is not None else 999) <= 30
        waiting += latest["assistant_turns"] == 0
        friction += sum(r["errors"] + sum(r["cues"].values()) for r in grp) >= 3

    lines = [
        f"# 30-Day Portfolio Review #{run_num} — {today.isoformat()}",
        "",
        "## 1. Archive & Session Coverage",
        f"- **Indexed sessions:** {len(sessions)} | **New or changed this run:** {len(pending)} | **Excluded:** {len(sessions) - len(eligible)} | **Deduplicated health observations:** {len(facts)}",
        "",
        "| Source | Manifest Files | Indexed Sessions | Health Observations | Tool Error Signals |",
        "|---|---:|---:|---:|---:|",
    ]
    all_sources = sorted(set(files_by_source) | {r["source"] for r in sessions})
    for src in all_sources:
        sub = [r for r in facts if r["source"] == src]
        scount = sum(r["source"] == src for r in sessions)
        fcount = files_by_source.get(src.removesuffix("-prompts"), 0) if src.endswith("-prompts") else files_by_source.get(src, 0)
        lines.append(f"| `{src}` | {fcount} | {scount} | {len(sub)} | {sum(r['errors'] for r in sub)} |")

    aged_60 = sum((days_since(r["first_ts"], today) or 0) >= 60 for r in warnings_45d)
    lines += [
        "",
        "## 2. Portfolio Health & Retention Guard",
        f"- **Known project folders ({len(folders)}):** {active} active (<=30d), {waiting} prompt-only/unanswered, {friction} high-friction (>=3 error or correction signals).",
        f"- **Retention risk (`retention_warning_45d`):** **{len(warnings_45d)}** unreviewed sessions aged >=45 days (including {aged_60} aged >=60 days). Verify local `cleanupPeriodDays >= 60` so transcripts are never swept between 30-day reviews.",
        f"- **Warnings by source:** `{dict(Counter(r['source'] for r in warnings_45d))}`",
        "",
        "## 3. Cross-Project Recurring User Corrections (R27 / G8)",
        f"- **Cues recurring in >=2 distinct project folders:** `{dict(sorted(repeated_cues.items()))}`",
        "- _Rule:_ When a user correction repeats across projects, inspect shared root instructions, hooks, and skills before patching one project locally.",
        "",
        "## 4. Staged Candidate Lessons (For Review — Not Auto-Applied)",
    ]

    candidates: list[dict[str, Any]] = []
    links: dict[tuple[str, str], list[str]] = defaultdict(list)
    fresh_keys = {key_fn(r) for r in pending}
    prior_ids = {cid for row in old_rows for cid in row.get("candidate_ids", [])}

    def emit(cid: str, title: str, group: list[dict[str, Any]], obs: str, change: str, check: str) -> None:
        places = {r["folder"] for r in group if r["folder"]}
        if cid in prior_ids or len(places) < 2 or not any(key_fn(r) in fresh_keys for r in group):
            return
        ev = f"{obs} Observed across {len(group)} sessions in {len(places)} distinct project folders."
        candidates.append({
            "id": cid,
            "title": title,
            "lesson": change,
            "type": "change",
            "priority": "medium",
            "date_recorded": today.isoformat(),
            "source_type": "portfolio_review",
            "source_session_or_path": paths.portable_path_str(report_path.as_posix()),
            "excerpt_file": paths.portable_path_str(report_path.as_posix()),
            "what_happened": ev,
            "root_cause": f"G8 cross-project pattern: {title}",
            "root_cause_group": "G8",
            "owner": "user",
            "author_model": author_model,
            "reviewer_model": None,
            "stage": "candidate",
            "proposed_change": change,
            "target_files": [],
            "derived_places": [],
            "verification_check": check,
            "check_date": None,
            "result": None,
        })
        for r in group:
            if key_fn(r) in fresh_keys:
                links[key_fn(r)].append(cid)
        lines.extend(["", f"### `{cid}` — {title}", f"- **Evidence:** {ev}", f"- **Proposed Change:** {change}", f"- **Verification Check:** {check}"])

    emit(
        f"PR-{run_num:02d}-01",
        "Compare cross-project user corrections before local prompt edits",
        [r for r in facts if r["folder"] and repeated_cues.keys() & r["cues"].keys()],
        f"{len(repeated_cues)} distinct correction phrases recur across multiple projects.",
        "Sample two independent project sessions for each recurring correction cue and patch shared root instructions or skills if systemic.",
        "Each systemic lesson cites >=2 independent project sessions.",
    )
    err_clusters = [r for r in facts if r["errors"] >= 3]
    emit(
        f"PR-{run_num:02d}-02",
        "Audit repeated tool error loops across harnesses",
        err_clusters,
        f"{sum(r['errors'] for r in err_clusters)} tool errors clustered in sessions with >=3 errors each.",
        "Group repeated tool failures by tool name and exit code to add preflight checks or helper scripts instead of blind retries.",
        "Error-loop sessions (>=3 consecutive tool failures) drop on next 30-day review.",
    )
    emit(
        f"PR-{run_num:02d}-03",
        "Separate prompt-only logs from verified assistant completions",
        [r for r in facts if r["source"].endswith("-prompts") and not r["assistant_turns"]],
        "Prompt-only history entries exist without full assistant transcripts.",
        "Raise transcript retention (cleanupPeriodDays: 60) and sync raw transcripts regularly so assistant turns survive for review.",
        "Zero unarchived sessions aged >=45 days on subsequent 30-day runs.",
    )

    if not candidates:
        lines.append("\n_No new cross-project candidate clusters tripped thresholds in this delta._")

    lines += [
        "",
        "## 5. Self-Overhaul Detector Note",
        "After reviewing this report, inspect one false positive or missed friction session, refine the detector or custom redaction terms if needed, and record the before/after check.",
    ]

    report_text, _ = redact.redact_text("\n".join(lines) + "\n", terms_file=terms_file)
    cand_text, _ = redact.redact_text(dump_json(candidates), terms_file=terms_file)
    if sum(redact.scan_text(report_text + cand_text, terms_file=terms_file).values()) != 0:
        raise RuntimeError("Redaction gate failed on portfolio report/candidates; ledger left unchanged.")

    for r in pending:
        item = {k: r[k] for k in ("session_id", "source", "project_folder", "first_ts", "last_ts", "msg_count", "content_sha256")}
        cids = links[key_fn(r)]
        known[key_fn(r)] = {
            **item,
            "review_date": today.isoformat(),
            "review_run_id": f"portfolio-{run_num}",
            "result": "excluded" if r["excluded"] else ("candidate_emitted" if cids else "reviewed_no_new_finding"),
            "candidate_ids": cids,
        }

    # Atomic commit order: report -> staged candidates -> checkpoint ledger last
    atomic_write(report_path, report_text)
    atomic_write(stage_path, cand_text)
    atomic_write(ledger_path, dump_json(list(known.values())))

    return {
        "run_number": run_num,
        "reviewed_sessions": len(pending),
        "ledger_total": len(known),
        "health_observations": len(facts),
        "retention_warning_45d": len(warnings_45d),
        "candidates_emitted": len(candidates),
        "report_path": report_path.as_posix(),
        "candidates_path": stage_path.as_posix(),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true", help="Discover, sync, and rebuild the redacted search index before reviewing")
    ap.add_argument("--data-dir", type=Path, default=None, help="Override private archive directory")
    ap.add_argument("--reports-dir", type=Path, default=None, help="Directory for Markdown portfolio reports")
    ap.add_argument("--scan-root", type=Path, action="append", default=[], help="Extra history folder or export file to include")
    ap.add_argument("--author-model", default="portfolio-detector", help="Model/detector identifier recorded on staged candidates")
    args = ap.parse_args()

    data_dir, cfg = paths.load_or_init_config(
        data_dir=args.data_dir,
        extra_scan_roots=args.scan_root,
        project_roots=[Path.cwd()],
        refresh=args.refresh or bool(args.scan_root),
    )
    if args.refresh or not (data_dir / "index" / "history_search.sqlite").is_file():
        sync_res = archive_sync.run_sync(data_dir, cfg, dry=False)
        sync_errors = {k: v["errors"] for k, v in sync_res.get("sources_synced", {}).items() if v.get("errors")}
        if sync_errors:
            raise RuntimeError(f"Archive sync encountered errors; aborting portfolio checkpoint advance: {sync_errors}")
        history_index.build_index(data_dir, cfg)

    result = run_review(
        data_dir=data_dir,
        reports_dir=args.reports_dir,
        author_model=args.author_model,
    )
    print(dump_json(result))


if __name__ == "__main__":
    main()
