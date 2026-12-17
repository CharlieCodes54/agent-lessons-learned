"""Offline signal miner and static harness/skill auditor for agent-lessons-learned.

Zero third-party dependencies.
1. Static Audit (--static-audit): inspects discovered instruction surfaces (CLAUDE.md,
   AGENTS.md, GEMINI.md, .cursorrules, settings.json, and skills/*/SKILL.md) for:
   - Broken YAML frontmatter in skills (G8)
   - Oversized skill descriptions (>250 chars) bloating startup context (G1)
   - Duplicate/drifted skills between global and project folders (G4)
   - Oversized root instruction files (>200 lines / >12,000 chars) risking middle-loss (G1)
   - Short transcript retention (cleanupPeriodDays < 60 in Claude settings.json) (G7)
2. History Signal Miner (--mine): scans the redacted SQLite index across all sessions for:
   - user_correction, repeated_instruction, ignored_rule, context_or_token_waste,
     false_done_rework (assistant claims "done/fixed" immediately followed by user pushback),
     tool_error, error_loop_3plus (3+ consecutive tool errors), and positive_praise ("keep" signals).
   - Deduplicates, stratifies across sources/projects/months, re-redacts, verifies zero leaks,
     and exports bounded excerpt windows to <data_dir>/evidence/ + mining_queue.json.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
from typing import Any, Iterator

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths
import redact

FAIL = "actionable_failure_lesson"
KEEP = "actionable_keep_lesson"
OTHER = "other"

RULES: dict[str, str] = {
    "user_correction": (
        r"wrong|why did you|instead|not what|stop|revert|undo|still (?:not|haven't|havent|broken)"
        r"|you (?:are not|didn.t|didnt|missed|should have)|i said|not working|doesn.?t work"
        r"|that.s not|try again|no[,!]|fix (?:this|that|it)|same issue|not responding|failed|error"
    ),
    "repeated_instruction": r"again|already asked|i told you|like i asked|i already|asked you|repeat",
    "ignored_rule": r"ignore[ds]?|forgot|supposed to|instructions?|rules?|already told|without approval|did not follow",
    "context_or_token_waste": r"context|tokens?|too long|wast\w*|overkill|bloat\w*|too much|verbose|compaction",
    "positive_praise": (
        r"perfect(?:ly)?|awesome|great(?: job)?|keep that|looks good|love[ d]?(?: it| this| that| the)"
        r"|exactly (?:right|what i)|(?:that|it|this) work(?:ed|s)|good (?:work|job|idea|call)"
        r"|well done|nice work|much better|all good|excellent|beautiful|amazing|fantastic|good to go|that.s good|successfully"
    ),
}
PATTERNS = {k: re.compile(r"\b(?:" + v + r")(?!\w)", re.I) for k, v in RULES.items()}
TAGS = list(RULES) + ["false_done_rework", "tool_error", "error_loop_3plus"]
ERROR_RE = re.compile(r":error\b|:exit=(?!0\b)-?\d+|no files matching the criteria|stop hook error", re.I)


def atomic_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def detect_signals(rows: list[dict[str, Any]]) -> Iterator[list[str]]:
    seen: set[str] = set()
    done = False
    streak = 0
    for row in rows:
        tags: list[str] = []
        text = row.get("text", "")
        role = row.get("role", "")
        if role == "user" and text:
            tags = [k for k, p in PATTERNS.items() if p.search(text)]
            if re.match(r"approved\b", text, re.I) and "positive_praise" not in tags:
                tags.append("positive_praise")
            key = text.casefold()
            if len(key) > 12 and key in seen and "repeated_instruction" not in tags:
                tags.append("repeated_instruction")
            seen.add(key)
            if done and ("user_correction" in tags or re.search(r"\b(redo|broken|still|fix)\b", key)):
                tags.append("false_done_rework")
            done = False
            streak = 0
        elif role == "assistant" and text:
            done = bool(re.search(r"\b(done|completed|fixed|finished|all set)\b", text, re.I))

        if ERROR_RE.search(row.get("tool_summary") or "") or (role in ("tool", "user") and ERROR_RE.search(text)):
            tags.append("tool_error")
            streak += 1
            if streak >= 3:
                tags.append("error_loop_3plus")
        elif role == "tool":
            streak = 0
        yield tags


def classify_turn(text: str, tags: list[str], role: str = "user", context: str = "") -> str:
    t = text.lower()
    if "error_loop_3plus" in tags:
        return FAIL
    if role != "user" or t.startswith(("<session_context>", "<system-", "this session is being continued", "[request interrupted")):
        return OTHER
    if re.match(r"(### session update|<ide_|<pasted_content|<command-|<local-command|\*\*user\*\*|\[image:)", t):
        return OTHER
    if re.search(r"what (?:im|i.m|i am) doing wrong|are not able to|instead of .*\?", t):
        return OTHER
    if {"false_done_rework", "tool_error"} & set(tags) or re.search(
        r"\b(wrong|like i asked|i told you|you are not|still haven.?t|why did you|not what|you missed|you forgot|not working|same issue|doesn.?t work|too long|wasting|too much|overkill)\b",
        t,
    ):
        return FAIL
    if "positive_praise" in tags and not re.search(
        r"\b(would be|would look|is it|not|isn.t|how|a) (?:a )?(great|good|perfect)|failed|only worked|no other",
        t,
    ):
        if len(t) > 12 or context:
            return KEEP
    if "user_correction" in tags or (
        "repeated_instruction" in tags and not t.endswith("?") and not re.search(r"\b(future|ever|if|later|tomorrow)\b", t)
    ):
        return FAIL
    if "ignored_rule" in tags and re.search(r"you|forgot|ignore|follow", t):
        return FAIL
    if "context_or_token_waste" in tags and re.search(r"limit|lost|running out|save|reduce|compact|full|low on", t):
        return FAIL
    return OTHER


def mask_extra(text: str, terms_file: Path | None = None) -> str:
    masked = re.sub(
        r"https?://\S+|[A-Za-z0-9_+=/-]{48,}|\b\d{1,6} [\w ]{2,35} (?:ave|street|road|blvd|lane|drive)\b[^.]*",
        "[masked]",
        text,
        flags=re.I,
    )
    return redact.redact_text(masked, terms_file=terms_file)[0]


def parse_frontmatter(md_text: str) -> tuple[dict[str, str] | None, str | None]:
    if not md_text.startswith("---"):
        return None, "missing_frontmatter"
    lines = md_text.splitlines()
    end_idx = None
    for idx in range(1, min(len(lines), 60)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, "unclosed_frontmatter"

    meta: dict[str, str] = {}
    cur_key: str | None = None
    for raw in lines[1:end_idx]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith((" ", "\t")) and cur_key:
            meta[cur_key] = (meta[cur_key] + " " + raw.strip()).strip()
            continue
        if ":" not in raw:
            return None, f"invalid_yaml_line: {raw[:60]}"
        k, v = raw.split(":", 1)
        k = k.strip()
        v = v.strip()
        # Unquoted colon inside scalar value is a classic YAML syntax break in SKILL.md
        if v and v[0] not in ('"', "'", "|", ">", "[") and ": " in v:
            return None, f"unquoted_colon_in_{k}"
        meta[k] = v.strip("\"'")
        cur_key = k
    if "name" not in meta or "description" not in meta:
        return None, "missing_name_or_description"
    return meta, None


def run_static_audit(data_dir: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    surfaces = cfg.get("surfaces", [])
    terms_file = data_dir / "index" / "custom_redact_terms.txt"

    broken_skills: list[dict[str, Any]] = []
    oversized_descriptions: list[dict[str, Any]] = []
    skill_hashes_by_name: dict[str, list[tuple[str, str]]] = defaultdict(list)
    oversized_instructions: list[dict[str, Any]] = []
    retention_warnings: list[dict[str, Any]] = []

    for surf in surfaces:
        sroot = Path(surf["root"])
        if not sroot.is_dir():
            continue
        for rel_f in surf.get("files", []):
            fp = sroot / rel_f
            if not fp.is_file():
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")
            if fp.name == "settings.json":
                try:
                    st = json.loads(txt)
                    days = st.get("cleanupPeriodDays")
                    if days is None or (isinstance(days, (int, float)) and days < 60):
                        retention_warnings.append({
                            "path": fp.as_posix(),
                            "current_days": days if days is not None else 30,
                            "recommended_days": 60,
                        })
                except ValueError:
                    pass
            elif fp.suffix.lower() == ".md" or fp.name in (".cursorrules", ".windsurfrules"):
                line_count = len(txt.splitlines())
                char_count = len(txt)
                if line_count > 200 or char_count > 12000:
                    oversized_instructions.append({
                        "path": fp.as_posix(),
                        "lines": line_count,
                        "chars": char_count,
                    })

        for rel_d in surf.get("dirs", []):
            dp = sroot / rel_d
            if not dp.is_dir() or "skills" not in rel_d:
                continue
            for skill_md in sorted(dp.glob("*/SKILL.md")):
                txt = skill_md.read_text(encoding="utf-8", errors="replace")
                digest = hashlib.sha256(txt.encode("utf-8", errors="replace")).hexdigest()
                sname = skill_md.parent.name
                skill_hashes_by_name[sname].append((skill_md.as_posix(), digest))
                meta, err = parse_frontmatter(txt)
                if err:
                    broken_skills.append({"path": skill_md.as_posix(), "error": err})
                elif meta:
                    desc = meta.get("description", "")
                    if len(desc) > 250:
                        oversized_descriptions.append({
                            "path": skill_md.as_posix(),
                            "skill": sname,
                            "description_chars": len(desc),
                        })

    drifted_duplicates = []
    for sname, locs in sorted(skill_hashes_by_name.items()):
        if len(locs) > 1 and len({h for _, h in locs}) > 1:
            drifted_duplicates.append({"skill": sname, "locations": [p for p, _ in locs]})

    candidates: list[dict[str, Any]] = []
    if broken_skills:
        candidates.append({
            "id": "A01",
            "title": "Quote or fold invalid YAML frontmatter in skills",
            "type": "change",
            "priority": "high",
            "root_cause_group": "G8",
            "what_happened": f"{len(broken_skills)} SKILL.md files have malformed or unquoted YAML frontmatter and may fail discovery.",
            "proposed_change": "Quote description scalars containing colons and ensure name + description exist in YAML frontmatter.",
            "target_files": [x["path"] for x in broken_skills[:10]],
            "verification_check": "All SKILL.md files pass strict YAML frontmatter check with 0 errors.",
        })
    if oversized_descriptions:
        total_excess = sum(x["description_chars"] - 160 for x in oversized_descriptions if x["description_chars"] > 160)
        candidates.append({
            "id": "A02",
            "title": "Trim oversized skill descriptions to cut startup context bloat",
            "type": "change",
            "priority": "medium",
            "root_cause_group": "G1",
            "what_happened": f"{len(oversized_descriptions)} skills have descriptions over 250 chars (~{total_excess} excess chars loaded every turn).",
            "proposed_change": "Keep trigger phrases in frontmatter description (<=200 chars) and move long examples into the SKILL.md body.",
            "target_files": [x["path"] for x in oversized_descriptions[:10]],
            "verification_check": "All skill descriptions <= 250 chars while retaining trigger phrases.",
        })
    if drifted_duplicates:
        candidates.append({
            "id": "A03",
            "title": "Reconcile drifted duplicate skills across global and project folders",
            "type": "change",
            "priority": "medium",
            "root_cause_group": "G4",
            "what_happened": f"{len(drifted_duplicates)} skills exist in multiple scopes with different content.",
            "proposed_change": "Compare duplicate skill folders by hash and document intentional local overrides.",
            "target_files": [loc for d in drifted_duplicates[:5] for loc in d["locations"]],
            "verification_check": "Duplicate skill check reports 0 unintentional mismatches.",
        })
    if oversized_instructions:
        candidates.append({
            "id": "A04",
            "title": "Keep root instruction files within 200-line / 12,000-char budget",
            "type": "change",
            "priority": "medium",
            "root_cause_group": "G1",
            "what_happened": f"{len(oversized_instructions)} root instruction files exceed 200 lines or 12,000 chars, risking lost-in-the-middle degradation.",
            "proposed_change": "Move domain-specific reference tables into on-demand skills or linked docs; keep root instructions concise.",
            "target_files": [x["path"] for x in oversized_instructions],
            "verification_check": "Root instruction files fit <= 200 lines and <= 12,000 characters.",
        })
    if retention_warnings:
        candidates.append({
            "id": "A05",
            "title": "Raise local transcript retention to 60 days for 30-day reviews",
            "type": "change",
            "priority": "high",
            "root_cause_group": "G7",
            "what_happened": f"{len(retention_warnings)} Claude settings.json files have cleanupPeriodDays < 60 (default 30 sweeps transcripts before monthly review).",
            "proposed_change": "Set cleanupPeriodDays to 60 in settings.json (with user approval) to give a 2x safety margin for 30-day portfolio reviews.",
            "target_files": [x["path"] for x in retention_warnings],
            "verification_check": "settings.json contains cleanupPeriodDays >= 60.",
        })

    report = {
        "broken_skills": broken_skills,
        "oversized_descriptions": oversized_descriptions,
        "drifted_duplicates": drifted_duplicates,
        "oversized_instructions": oversized_instructions,
        "retention_warnings": retention_warnings,
        "audit_candidates": candidates,
    }
    raw_json = json.dumps(report, ensure_ascii=False)
    cleaned_json, _ = redact.redact_text(raw_json, terms_file=terms_file)
    report_clean = json.loads(cleaned_json)
    atomic_json(data_dir / "index" / "static_audit.json", report_clean)
    return report_clean


def mine_session(db: sqlite3.Connection, session: dict[str, Any], terms_file: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    sid = session["session_id"]
    src = session["source"]
    rows = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM messages WHERE source=? AND session_id=? AND excluded=0 ORDER BY timestamp_utc, rowid",
            (src, sid),
        )
    ]
    for r in rows:
        r["text"] = " ".join((r.get("content_redacted") or "").split())

    counts: Counter[str] = Counter(dict.fromkeys(TAGS, 0))
    labels: Counter[str] = Counter()
    candidates: list[dict[str, Any]] = []

    turns = [
        i
        for i, r in enumerate(rows)
        if r["text"] and r["role"] in ("user", "assistant") and not r["text"].startswith("<session_context>")
    ]

    for i, tags in enumerate(detect_signals(rows)):
        if not tags:
            continue
        counts.update(tags)
        row = rows[i]
        text = row["text"] or (row.get("tool_summary") or "")
        near = sorted(set(turns + [i]), key=lambda j: (abs(i - j), j))[:4]
        if len(near) < 3:
            near += [j for j, r in enumerate(rows) if j not in near and r.get("tool_summary")][: 3 - len(near)]
        context = [rows[j] for j in sorted(near)]
        asst_ctx = " ".join(r["text"][:80] for r in context if r["role"] == "assistant")
        label = classify_turn(text, tags, row["role"], asst_ctx)
        labels[label] += 1

        if label == OTHER or len(near) < 2 or len(text) > 1800 or not any(r["role"] == "user" for r in context):
            continue

        score = (
            min(6, 2 * len(tags))
            + 4 * ("false_done_rework" in tags)
            + 4 * (25 <= len(text) <= 350)
            + 3 * any(r["role"] == "assistant" and r["text"] for r in context)
        )
        if len(text) > 355 or text.startswith(("#", "<")):
            score -= 10
        if re.search(
            r"\b(you (?:didn.?t|are not|missed)|not what|still haven.?t|like i asked|i told you|same issue|that worked|great job|looks good|everything works|too (?:much|long)|skipped|not working)\b",
            text,
            re.I,
        ):
            score += 9
        if row["role"] == "user":
            score += 5
        if "error_loop_3plus" in tags:
            score += 17
        if re.search(
            r"\b(password|api key|passkey|credential|account number)\b",
            " ".join(r["text"][:355] for r in context),
            re.I,
        ):
            continue

        def fmt_snip(r: dict[str, Any]) -> str:
            val = r["text"] or (r.get("tool_summary") or "")
            if val.startswith("<system-reminder>"):
                return "[system context omitted]"
            width = 280 if r is row else 150
            return val[:width]

        clip = "\n".join(("> " if r is row else "  ") + f"{r['role']}: {fmt_snip(r)}" for r in context)
        dedup_key = hashlib.sha256(re.sub(r"\W+", "", text.lower())[:180].encode("utf-8")).hexdigest()
        candidates.append({
            "source": src,
            "session_id": sid,
            "project_folder": session.get("project_folder", ""),
            "model": row.get("model") or session.get("models_used") or "unknown",
            "timestamp_utc": row.get("timestamp_utc", ""),
            "signal_tags": tags,
            "classifier_label": label,
            "msg_id": row["msg_id"],
            "score": score,
            "context": mask_extra(clip, terms_file=terms_file),
            "key": dedup_key,
            "turn_ids": [r["msg_id"] for r in context],
        })

    summary = {
        "source": src,
        "session_id": sid,
        "project_folder": session.get("project_folder", ""),
        "month": (session.get("first_ts") or "")[:7],
        "scanned": len(rows),
        "signal_counts": dict(counts),
        "classifications": dict(labels),
    }
    return summary, candidates


def select_diverse_candidates(candidates: list[dict[str, Any]], max_windows: int = 80) -> list[dict[str, Any]]:
    if not candidates:
        return []
    pool = sorted(candidates, key=lambda c: (-c["score"], c["msg_id"]))
    fail_cap = max(1, int(max_windows * 0.78))
    keep_cap = max(1, max_windows - fail_cap)
    quota = {FAIL: fail_cap, KEEP: keep_cap}

    selected: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    used_sessions: set[tuple[str, str]] = set()

    def try_pick(pred: Any, allow_reuse_session: bool = False) -> bool:
        for c in pool:
            lbl = c["classifier_label"]
            skey = (c["source"], c["session_id"])
            if quota.get(lbl, 0) <= 0 or c["key"] in seen_keys:
                continue
            if not allow_reuse_session and skey in used_sessions:
                continue
            if not pred(c):
                continue
            selected.append(c)
            seen_keys.add(c["key"])
            used_sessions.add(skey)
            quota[lbl] -= 1
            return True
        return False

    # 1. Cover every distinct source tool
    for src in sorted({c["source"] for c in pool}):
        try_pick(lambda c, s=src: c["source"] == s)

    # 2. Cover distinct calendar months
    for month in sorted({(c["timestamp_utc"] or "")[:7] for c in pool if c.get("timestamp_utc")}):
        try_pick(lambda c, m=month: (c["timestamp_utc"] or "").startswith(m))

    # 3. Cover top distinct project folders
    top_folders = [f for f, _ in Counter(c["project_folder"] for c in pool if c["project_folder"]).most_common(15)]
    for folder in top_folders:
        try_pick(lambda c, fl=folder: c["project_folder"] == fl)

    # 4. Fill remaining quota by highest score (distinct sessions first, then allow multiple from rich sessions)
    for allow_reuse in (False, True):
        for lbl in (KEEP, FAIL):
            while quota[lbl] > 0:
                if not try_pick(lambda c, l=lbl: c["classifier_label"] == l, allow_reuse_session=allow_reuse):
                    break

    return selected


def export_excerpts(data_dir: Path, selected: list[dict[str, Any]]) -> list[dict[str, Any]]:
    evidence_dir = data_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    for old_f in evidence_dir.glob("excerpt_*.txt"):
        old_f.unlink()

    queue: list[dict[str, Any]] = []
    for n, c in enumerate(selected, 1):
        path = evidence_dir / f"excerpt_{n:03d}.txt"
        meta = {
            k: c[k]
            for k in ("source", "session_id", "project_folder", "model", "timestamp_utc", "signal_tags", "classifier_label")
        }
        raw_body = "\n".join(f"{k}: {v}" for k, v in meta.items()) + "\n\n" + c["context"]
        body, _ = redact.redact_text(raw_body, terms_file=terms_file)
        if sum(redact.scan_text(body, terms_file=terms_file).values()) != 0:
            raise RuntimeError(f"Redaction gate blocked excerpt {path}")
        path.write_text(body[:1500] + "\n", encoding="utf-8")
        queue.append({
            **meta,
            "excerpt_id": f"E{n:03d}",
            "batch": (n - 1) // 10 + 1,
            "excerpt_file": path.as_posix(),
            "msg_id": c["msg_id"],
            "turn_ids": c["turn_ids"],
            "score": c["score"],
        })

    atomic_json(data_dir / "index" / "mining_queue.json", queue)
    return queue


def run_miner(data_dir: Path, max_windows: int = 80) -> dict[str, Any]:
    start = time.monotonic()
    canary = redact.canary_test(data_dir / "index" / "redaction_canary_log.json")
    if not canary["passed"]:
        raise RuntimeError("Redaction canary test failed")

    db_path = data_dir / "index" / "history_search.sqlite"
    if not db_path.is_file():
        raise FileNotFoundError(f"Missing search index: {db_path}. Run history_index.py build first.")

    terms_file = data_dir / "index" / "custom_redact_terms.txt"
    total_signals: Counter[str] = Counter()
    scores: list[dict[str, Any]] = []
    all_candidates: list[dict[str, Any]] = []

    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        sessions = [dict(x) for x in db.execute("SELECT * FROM sessions WHERE excluded=0 ORDER BY source, session_id")]
        for sess in sessions:
            s_summary, cands = mine_session(db, sess, terms_file)
            scores.append(s_summary)
            all_candidates.extend(cands)
            total_signals.update(s_summary["signal_counts"])

    selected = select_diverse_candidates(all_candidates, max_windows=max_windows)
    queue = export_excerpts(data_dir, selected)
    atomic_json(data_dir / "index" / "session_signal_scores.json", scores)

    log = {
        "sessions_scanned": len(scores),
        "messages_scanned": sum(s["scanned"] for s in scores),
        "total_candidates_flagged": len(all_candidates),
        "excerpts_exported": len(queue),
        "labels": dict(Counter(x["classifier_label"] for x in queue)),
        "signals": dict(total_signals),
        "scan_survivors": 0,
        "elapsed_seconds": round(time.monotonic() - start, 3),
    }
    atomic_json(data_dir / "index" / "mine_run_log.json", log)
    return log


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mine", action="store_true", help="Scan redacted history index and export bounded evidence excerpts")
    ap.add_argument("--static-audit", action="store_true", help="Audit local skills, YAML frontmatter, descriptions, and instruction budgets")
    ap.add_argument("--max-windows", type=int, default=80, help="Maximum deduplicated excerpt windows to export (default 80)")
    ap.add_argument("--data-dir", type=Path, default=None)
    args = ap.parse_args()

    data_dir, cfg = paths.load_or_init_config(data_dir=args.data_dir)
    out: dict[str, Any] = {}
    if args.static_audit:
        out["static_audit"] = run_static_audit(data_dir, cfg)
    if args.mine:
        out["mine"] = run_miner(data_dir, max_windows=args.max_windows)
    if not out:
        ap.print_help()
        return
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
