"""Zero-dependency archive normalizer, redactor, and SQLite FTS5 search index builder.

Reads <data_dir>/raw/ in read-only mode, verifies the 62-canary redaction gate,
normalizes transcripts across Claude Code, Codex, Gemini CLI, Hermes, Cursor,
Cline/Roo Code, Continue, Aider, T3, LM Studio, and web exports, redacts every
message and metadata field, verifies zero redaction survivors, and builds
<data_dir>/index/history_search.sqlite with FTS5 BM25 search.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import functools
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

BAD = (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, OverflowError)
CALLS = {
    "tool_use", "server_tool_use", "toolCall", "function_call", "custom_tool_call",
    "web_search_call", "commandExecution", "fileChange", "mcpToolCall", "webSearch",
    "command_execution", "dynamic_tool", "file_change", "file_search", "web_search", "tool:start",
}
RESULTS = {"tool_result", "toolResult", "function_call_output", "custom_tool_call_output", "tool:result"}
ROLES = {
    "gemini": "assistant",
    "model": "assistant",
    "ai": "assistant",
    "bot": "assistant",
    "human": "user",
    "developer": "system",
    "error": "system",
    "info": "system",
    "toolResult": "tool",
    "userMessage": "user",
    "agentMessage": "assistant",
}

SCHEMA = """
CREATE TABLE sessions(
    session_id TEXT,
    source TEXT,
    project_folder TEXT,
    models_used TEXT,
    first_ts TEXT,
    last_ts TEXT,
    msg_count INTEGER,
    user_turns INTEGER,
    assistant_turns INTEGER,
    tool_calls INTEGER,
    excluded INTEGER,
    PRIMARY KEY (source, session_id)
);
CREATE TABLE messages(
    rowid INTEGER PRIMARY KEY,
    msg_id TEXT UNIQUE,
    session_id TEXT,
    source TEXT,
    project_folder TEXT,
    model TEXT,
    role TEXT,
    timestamp_utc TEXT,
    content_redacted TEXT,
    tool_summary TEXT,
    rel_path TEXT,
    excluded INTEGER
);
CREATE INDEX by_session ON messages(source, session_id);
CREATE VIRTUAL TABLE messages_fts USING fts5(
    content_redacted,
    tool_summary,
    project_folder,
    source,
    content='messages',
    content_rowid='rowid'
);
"""


def stamp(value: Any, fallback: str) -> str:
    if value is None or value == "":
        return fallback
    try:
        if isinstance(value, str) and not value.isdigit():
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if not dt.tzinfo:
                dt = dt.replace(tzinfo=timezone.utc)
        else:
            val = float(value)
            while val > 1e11:
                val /= 1000.0
            dt = datetime.fromtimestamp(val, timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, TypeError, OverflowError, OSError):
        return fallback


def summarize_tool(block: dict[str, Any]) -> str:
    name = block.get("toolName") or block.get("name") or block.get("tool") or block.get("type", "tool")
    label = re.sub(r"[^\w.:-]", "_", str(name)[:90])
    if (
        block.get("is_error")
        or block.get("isError")
        or block.get("error")
        or block.get("status") in ("failed", "error", "declined")
    ):
        label += ":error"
    out = block.get("output")
    code = block.get("exitCode", block.get("exit_code"))
    if isinstance(out, dict):
        code = out.get("exitCode", code)
    elif isinstance(out, str) and (match := re.search(r"(?i)exit(?:ed with)? code:?\s*(-?\d+)", out[:300])):
        code = match[1]
    if code is not None and re.fullmatch(r"-?\d+", str(code)):
        label += ":exit=" + str(code)
    return label


def extract_content(message: dict[str, Any], role: str) -> tuple[str, str, int, str]:
    text: list[str] = []
    labels: list[str] = []
    calls = 0
    content = message.get("content", message.get("text", ""))
    blocks = content if isinstance(content, list) else [content]
    if role == "tool":
        blocks = [message]
    for b in blocks:
        if isinstance(b, str):
            if b:
                text.append(b)
            continue
        if not isinstance(b, dict):
            continue
        kind = b.get("type", "text")
        if role != "tool" and kind in ("text", "input_text", "output_text"):
            if isinstance(b.get("text"), str):
                text.append(b["text"])
        elif kind not in ("thinking", "redacted_thinking", "reasoning"):
            calls += int(kind in CALLS)
            labels.append(summarize_tool(b))
            if kind in RESULTS and not text:
                role = "tool" if role != "user" or len(blocks) == 1 else role
    for b in message.get("toolCalls") or message.get("tool_calls") or []:
        if isinstance(b, dict):
            calls += 1
            fn = b.get("function")
            labels.append(summarize_tool(fn if isinstance(fn, dict) else b))
    if role == "user" and labels and not text:
        role = "tool"
    prose = "\n".join(text) if role in ("assistant", "user") else ""
    return role, prose, calls, ";".join(labels)[:500]


def iter_json_objects(path: Path, issues: Counter[str]) -> Iterator[dict[str, Any]]:
    if path.suffix.lower() == ".json":
        try:
            obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except BAD:
            issues["malformed_json"] += 1
            return
        if isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    yield item
        elif isinstance(obj, dict):
            yield obj
        return

    if path.suffix.lower() == ".zst":
        try:
            import zstandard  # optional dependency for zstd-compressed logs
        except ImportError:
            issues["zstd_unavailable"] += 1
            return
        with zstandard.open(path, "rt", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if line.strip():
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            yield obj
                    except BAD:
                        issues["malformed_line"] += 1
        return

    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if line.strip():
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        yield obj
                except BAD:
                    issues["malformed_line"] += 1


def parse_aider_markdown(path: Path, fallback_ts: str) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    session_id = "aider:1"
    cur_role: str | None = None
    buf: list[str] = []

    def flush() -> tuple[dict[str, Any], dict[str, Any]] | None:
        nonlocal buf, cur_role
        if cur_role and buf:
            txt = "\n".join(buf).strip()
            buf = []
            if txt:
                return {"sessionId": session_id, "timestamp": fallback_ts}, {"role": cur_role, "text": txt}
        buf = []
        return None

    idx = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("# aider chat started at "):
            item = flush()
            if item:
                yield item
            idx += 1
            ts_part = line.replace("# aider chat started at ", "").strip()
            session_id = f"aider:{idx}:{ts_part}"
            cur_role = None
        elif line.startswith("#### "):
            item = flush()
            if item:
                yield item
            cur_role = "user"
            buf.append(line[5:])
        else:
            if cur_role == "user" and not line.startswith("#### ") and buf and line == "":
                item = flush()
                if item:
                    yield item
                cur_role = "assistant"
            else:
                if cur_role is None:
                    cur_role = "assistant"
                buf.append(line)
    item = flush()
    if item:
        yield item


def iter_sqlite_rows(path: Path, kind: str, issues: Counter[str]) -> Iterator[dict[str, Any]]:
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        if kind == "cursor-vscdb" or "cursorDiskKV" in tables or "ItemTable" in tables:
            for tbl in ("cursorDiskKV", "ItemTable"):
                if tbl not in tables:
                    continue
                for row in db.execute(f"SELECT key, value FROM {tbl} WHERE key LIKE 'composerData:%' OR key LIKE 'bubbleId:%' OR key LIKE '%chat%'"):
                    val = row["value"]
                    if isinstance(val, bytes):
                        val = val.decode("utf-8", errors="replace")
                    if not isinstance(val, str) or not val.strip().startswith("{"):
                        continue
                    try:
                        data = json.loads(val)
                    except BAD:
                        continue
                    key = str(row["key"])
                    if isinstance(data.get("conversation"), list):
                        sid = data.get("composerId") or key
                        for turn in data["conversation"]:
                            if isinstance(turn, dict):
                                r_code = turn.get("type")
                                role = "user" if r_code == 1 else ("assistant" if r_code == 2 else turn.get("role", "assistant"))
                                yield {"sessionId": sid, "message": {"role": role, "text": turn.get("text", "")}}
                    elif "text" in data and ("type" in data or "role" in data):
                        parts = key.split(":")
                        sid = parts[1] if len(parts) >= 3 else key
                        r_code = data.get("type")
                        role = "user" if r_code == 1 else ("assistant" if r_code == 2 else data.get("role", "assistant"))
                        yield {"sessionId": sid, "message": {"role": role, "text": data.get("text", "")}}
            return

        if kind == "hermes" or ("sessions" in tables and "messages" in tables):
            sess_meta: dict[str, tuple[str, str]] = {}
            if "sessions" in tables:
                cols = {r[1] for r in db.execute("PRAGMA table_info(sessions)")}
                id_col = "id" if "id" in cols else ("session_id" if "session_id" in cols else None)
                if id_col:
                    for r in db.execute("SELECT * FROM sessions"):
                        d = dict(r)
                        sess_meta[str(d[id_col])] = (str(d.get("cwd") or d.get("workdir") or ""), str(d.get("model") or ""))
            cols = {r[1] for r in db.execute("PRAGMA table_info(messages)")}
            sid_col = "session_id" if "session_id" in cols else ("thread_id" if "thread_id" in cols else None)
            if sid_col:
                for r in db.execute("SELECT * FROM messages ORDER BY rowid"):
                    d = dict(r)
                    sid = str(d.get(sid_col) or "hermes")
                    cwd, model = sess_meta.get(sid, ("", ""))
                    yield {
                        "sessionId": sid,
                        "cwd": d.get("cwd") or cwd,
                        "model": d.get("model") or model,
                        "timestamp": d.get("timestamp") or d.get("created_at"),
                        "message": {
                            "role": d.get("role", "assistant"),
                            "content": d.get("content") or d.get("text") or "",
                            "tool_calls": json.loads(d["tool_calls"]) if isinstance(d.get("tool_calls"), str) and d["tool_calls"].startswith("[") else d.get("tool_calls"),
                        },
                    }
                return

        if kind == "t3-threads":
            projects = {}
            if "projection_projects" in tables:
                projects = dict(db.execute("SELECT project_id, workspace_root FROM projection_projects"))
            for prefix, msg in [("projection_", "thread_messages"), ("orchestration_v2_projection_", "messages")]:
                threads: dict[str, tuple[Any, Any]] = {}
                if prefix + "threads" in tables:
                    for row in db.execute("SELECT * FROM " + prefix + "threads"):
                        t = dict(row)
                        try:
                            data = json.loads(t.get("payload_json") or "{}")
                            sel = data.get("modelSelection") or json.loads(t.get("model_selection_json") or "{}") or {}
                            threads[t["thread_id"]] = (t.get("worktree_path") or projects.get(t.get("project_id")), sel.get("model"))
                        except BAD:
                            issues["malformed_thread"] += 1
                for table in (prefix + msg, prefix + "turn_items"):
                    if table not in tables:
                        continue
                    for row in db.execute("SELECT * FROM " + table + " ORDER BY thread_id, rowid"):
                        r = dict(row)
                        try:
                            sid = r["thread_id"]
                            cwd, model = threads.get(sid, ("", ""))
                            data = json.loads(r.get("payload_json") or "{}")
                            if table.endswith("turn_items"):
                                if r["type"] not in CALLS:
                                    continue
                                data.update(type=r["type"], role="tool")
                            else:
                                data.update(role=r["role"], text=data.get("text") or r.get("text") or r.get("search_text") or "")
                            yield {
                                "sessionId": sid,
                                "cwd": cwd,
                                "model": model,
                                "message": data,
                                "timestamp": r.get("created_at") or data.get("startedAt") or r.get("updated_at"),
                            }
                        except BAD:
                            issues["malformed_row"] += 1
            return

        if kind == "codex" and "thread_items" in tables:
            for row in db.execute("SELECT * FROM thread_items ORDER BY thread_id, rollout_ordinal"):
                try:
                    yield {"sessionId": row["thread_id"], "timestamp": row["created_at_ms"], "message": json.loads(row["item_json"])}
                except BAD:
                    issues["malformed_row"] += 1
            return

        if kind == "omp" and "history" in tables:
            for row in db.execute("SELECT * FROM history ORDER BY id"):
                yield {"sessionId": row["session_id"], "cwd": row["cwd"], "timestamp": row["created_at"], "role": "user", "text": row["prompt"]}
            return

        if "messages" in tables:
            for row in db.execute("SELECT * FROM messages ORDER BY rowid"):
                yield dict(row)


def expand_entry(o: dict[str, Any], kind: str, state: dict[str, Any]) -> Iterator[dict[str, Any]]:
    etype = o.get("type")

    if kind == "codex" and "payload" in o:
        payload = o["payload"]
        if not isinstance(payload, dict):
            return
        if etype == "session_meta":
            state.update(sid=payload.get("id") or payload.get("session_id") or state["sid"], cwd=payload.get("cwd") or "")
        elif etype == "turn_context":
            state["model"] = payload.get("model") or state["model"]
        elif etype == "response_item":
            yield payload
        return

    if kind == "omp" and etype in ("session", "model_change"):
        if etype == "session":
            state.update(sid=o.get("id", state["sid"]), cwd=o.get("cwd", ""))
        else:
            state["model"] = o.get("model", "")
        return

    if kind in ("claude-prompts", "antigravity") and "display" in o:
        yield {"role": "user", "text": o["display"]}
        return

    if kind == "cline":
        # Cline / Roo Code ui_messages.json or api_conversation_history.json
        if "say" in o or "ask" in o:
            role = "user" if o.get("say") == "user_feedback" or o.get("type") == "ask" else "assistant"
            yield {"role": role, "text": o.get("text", ""), "timestamp": o.get("ts")}
            return

    if kind == "continue" and "history" in o and isinstance(o["history"], list):
        state["sid"] = o.get("sessionId") or state["sid"]
        state["cwd"] = o.get("workspaceDirectory") or state["cwd"]
        for item in o["history"]:
            if isinstance(item, dict):
                msg = item.get("message", item)
                if isinstance(msg, dict):
                    yield msg
        return

    if kind == "web-export":
        # claude.ai or ChatGPT conversations.json export item
        if "chat_messages" in o and isinstance(o["chat_messages"], list):
            state["sid"] = o.get("uuid") or state["sid"]
            for cm in o["chat_messages"]:
                if isinstance(cm, dict):
                    sender = cm.get("sender", "assistant")
                    yield {
                        "role": "user" if sender == "human" else "assistant",
                        "text": cm.get("text", ""),
                        "timestamp": cm.get("created_at"),
                    }
            return
        if "mapping" in o and isinstance(o["mapping"], dict):
            state["sid"] = o.get("id") or o.get("conversation_id") or state["sid"]
            for node in o["mapping"].values():
                if not isinstance(node, dict):
                    continue
                msg = node.get("message")
                if not isinstance(msg, dict):
                    continue
                author = (msg.get("author") or {}).get("role", "assistant")
                parts = (msg.get("content") or {}).get("parts") or []
                txt = "\n".join(str(p) for p in parts if isinstance(p, str))
                if txt:
                    yield {"role": author, "text": txt, "timestamp": msg.get("create_time")}
            return

    if kind == "gemini-cli":
        if o.get("sessionId"):
            state.update(sid=o["sessionId"], cwd=o.get("projectHash", ""))
        if "$set" in o and isinstance(o["$set"], dict):
            state["events"] = o["$set"].get("messages", state["events"])
        elif isinstance(o.get("messages"), list):
            for m in o["messages"]:
                if isinstance(m, dict):
                    yield m
        elif isinstance(o.get("message"), str):
            yield {"role": etype, "text": o["message"]}
        elif etype:
            state["events"].append(o)
        return

    if kind == "lmstudio" and isinstance(o.get("messages"), list):
        state["model"] = o.get("lastUsedModel", "")
        for entry in o["messages"]:
            if not isinstance(entry, dict):
                continue
            v = entry["versions"][entry.get("currentlySelected", 0)] if "versions" in entry and entry["versions"] else entry
            if isinstance(v, dict):
                if "steps" in v and isinstance(v["steps"], list):
                    v = dict(v)
                    v["content"] = [
                        b
                        for s in v["steps"]
                        if isinstance(s, dict) and s.get("type") == "contentBlock" and (s.get("style") or {}).get("type") != "thinking"
                        for b in (s.get("content") or [])
                    ]
                    v["model"] = (v.get("senderInfo") or {}).get("senderName", "")
                yield v
        return

    if kind == "backboard" and isinstance(o.get("payload"), dict):
        if etype in ("user:message", "assistant:message", "system:warning"):
            yield dict(o["payload"], role=str(etype).split(":")[0])
        elif etype in ("tool:start", "tool:result"):
            yield dict(o["payload"], role="tool", type=etype)
        return

    if isinstance(o.get("messages"), list):
        for m in o["messages"]:
            if isinstance(m, dict):
                yield m
    elif isinstance(o.get("message"), dict):
        yield o["message"]
    else:
        yield o


def build_index(data_dir: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    start = time.monotonic()
    index_dir = data_dir / "index"
    index_dir.mkdir(parents=True, exist_ok=True)

    canary = redact.canary_test(index_dir / "redaction_canary_log.json")
    if not canary["passed"]:
        raise RuntimeError(f"Redaction canary gate failed: {canary}")

    terms_file = index_dir / "custom_redact_terms.txt"
    custom_re = redact.load_custom_pattern(terms_file)

    db_path = index_dir / "history_search.sqlite"
    temp_db = db_path.with_suffix(".building")
    temp_db.unlink(missing_ok=True)

    blocked_sessions: set[tuple[str, str]] = set()
    hidden_msgs: set[str] = set()
    if db_path.is_file():
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as old:
            blocked_sessions.update((r[0], r[1]) for r in old.execute("SELECT source, session_id FROM sessions WHERE excluded=1"))
            hidden_msgs.update(r[0] for r in old.execute("SELECT msg_id FROM messages WHERE excluded=1"))

    redaction_counts: Counter[str] = Counter(dict.fromkeys(redact.CATEGORIES, 0))

    @functools.lru_cache(maxsize=4096)
    def clean_short(val: str) -> str:
        res, hits = redact.redact_text(val, custom_re=custom_re)
        redaction_counts.update(hits)
        return res

    def clean_body(val: str) -> str:
        if not val:
            return ""
        res, hits = redact.redact_text(val, custom_re=custom_re)
        redaction_counts.update(hits)
        return res

    def safe_identifier(raw_id: str) -> str:
        """Keep UUIDs/safe slugs readable; hash/sanitize any session ID containing sensitive patterns."""
        cleaned, hits = redact.redact_text(raw_id, custom_re=custom_re)
        redaction_counts.update(hits)
        if sum(hits.values()) != 0 or sum(redact.scan_text(cleaned, custom_re=custom_re).values()) != 0:
            digest = hashlib.sha256(raw_id.encode("utf-8", errors="replace")).hexdigest()[:16]
            return f"sid-{digest}"
        return cleaned

    raw_root = data_dir / "raw"
    kind_map = {s["name"]: s["kind"] for s in cfg.get("sources", [])}
    seq: Counter[tuple[str, str]] = Counter()
    issues: dict[str, Counter[str]] = defaultdict(Counter)
    sess_agg: dict[tuple[str, str], dict[str, Any]] = {}

    # Track full Claude transcript UUIDs so prompt-only history.jsonl doesn't duplicate covered sessions
    covered_claude_uuids: set[str] = set()
    if raw_root.is_dir():
        for sdir in raw_root.iterdir():
            if sdir.is_dir() and kind_map.get(sdir.name) == "claude-code":
                for jf in (sdir / "projects").rglob("*.jsonl") if (sdir / "projects").is_dir() else []:
                    if "/subagents/" not in jf.as_posix():
                        covered_claude_uuids.add(jf.stem)

    conn = sqlite3.connect(str(temp_db))
    try:
        conn.executescript(SCHEMA)
        conn.execute("BEGIN")

        if raw_root.is_dir():
            for src_dir in sorted(p for p in raw_root.iterdir() if p.is_dir()):
                source = src_dir.name
                base_kind = kind_map.get(source, source)
                for fpath in sorted(p for p in src_dir.rglob("*") if p.is_file()):
                    rel = fpath.relative_to(src_dir).as_posix()
                    if fpath.suffix.lower() == ".pb" or "/subagents/" in f"/{rel}":
                        continue
                    file_kind = "claude-prompts" if fpath.name == "history.jsonl" and "claude" in base_kind else base_kind
                    fallback_ts = stamp(fpath.stat().st_mtime, "")
                    is_db = fpath.suffix.lower() in (".sqlite", ".sqlite3", ".db", ".vscdb")

                    default_sid = fpath.parent.name if file_kind in ("cline", "backboard") else fpath.stem
                    default_cwd = ""
                    if file_kind == "claude-code" and len(fpath.relative_to(src_dir).parts) >= 3:
                        default_cwd = fpath.parent.name

                    state: dict[str, Any] = {"sid": default_sid, "cwd": default_cwd, "model": "", "events": []}

                    try:
                        if file_kind == "aider" or fpath.name == ".aider.chat.history.md":
                            pair_iter: Iterator[tuple[dict[str, Any], dict[str, Any]]] = parse_aider_markdown(fpath, fallback_ts)
                        else:
                            raw_iter = iter_sqlite_rows(fpath, file_kind, issues[source]) if is_db else iter_json_objects(fpath, issues[source])

                            def gen_pairs() -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
                                for o in raw_iter:
                                    try:
                                        for m in expand_entry(o, file_kind, state):
                                            yield o, m
                                    except BAD:
                                        issues[source]["malformed_entry"] += 1
                                for ev in state["events"]:
                                    yield {}, ev

                            pair_iter = gen_pairs()

                        for o, m in pair_iter:
                            raw_sid = str(o.get("sessionId") or o.get("session_id") or o.get("conversationId") or state["sid"])
                            if file_kind == "claude-prompts":
                                if not o.get("sessionId") or raw_sid in covered_claude_uuids:
                                    continue
                            sid = safe_identifier(raw_sid)
                            mtype = m.get("type")
                            role = m.get("role") or mtype
                            role = ROLES.get(str(role), str(role))
                            if mtype in CALLS | RESULTS:
                                role = "tool"
                            if role not in ("user", "assistant", "system", "tool"):
                                continue
                            role, prose, tcalls, tsum = extract_content(m, role)
                            if not prose and not tsum and tcalls == 0:
                                continue

                            model = m.get("model") or o.get("model") or state["model"] or ""
                            if isinstance(model, dict):
                                model = model.get("model") or model.get("id") or ""
                            cwd = o.get("cwd") or o.get("project") or o.get("workspace") or state["cwd"] or ""
                            ts = stamp(m.get("timestamp") or o.get("timestamp") or m.get("created_at") or o.get("createdAt"), fallback_ts)

                            actual_source = clean_short(f"{source}-prompts" if file_kind == "claude-prompts" else source)
                            skey = (actual_source, sid)
                            seq[skey] += 1
                            mid = f"{actual_source}:{sid}:{seq[skey]}"
                            is_excl = int(skey in blocked_sessions or mid in hidden_msgs)

                            c_folder = clean_short(str(cwd))
                            c_model = clean_short(str(model))
                            c_rel = clean_short(rel)
                            c_text = "" if is_excl else clean_body(prose)
                            c_tool = "" if is_excl else clean_body(tsum)

                            conn.execute(
                                "INSERT INTO messages VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?)",
                                (mid, sid, actual_source, c_folder, c_model, role, ts, c_text, c_tool, c_rel, is_excl),
                            )

                            agg = sess_agg.get(skey)
                            if agg is None:
                                agg = {
                                    "project_folder": c_folder,
                                    "models": set(),
                                    "first_ts": ts,
                                    "last_ts": ts,
                                    "msg_count": 0,
                                    "user_turns": 0,
                                    "assistant_turns": 0,
                                    "tool_calls": 0,
                                    "excluded": int(skey in blocked_sessions),
                                }
                                sess_agg[skey] = agg
                            if c_folder and not agg["project_folder"]:
                                agg["project_folder"] = c_folder
                            if c_model:
                                agg["models"].add(c_model)
                            if ts and (not agg["first_ts"] or ts < agg["first_ts"]):
                                agg["first_ts"] = ts
                            if ts and (not agg["last_ts"] or ts > agg["last_ts"]):
                                agg["last_ts"] = ts
                            agg["msg_count"] += 1
                            agg["user_turns"] += int(role == "user")
                            agg["assistant_turns"] += int(role == "assistant")
                            agg["tool_calls"] += tcalls
                    except Exception as exc:
                        issues[source][type(exc).__name__] += 1

        for (actual_source, sid), agg in sorted(sess_agg.items()):
            conn.execute(
                "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    sid,
                    actual_source,
                    agg["project_folder"],
                    json.dumps(sorted(agg["models"])),
                    agg["first_ts"],
                    agg["last_ts"],
                    agg["msg_count"],
                    agg["user_turns"],
                    agg["assistant_turns"],
                    agg["tool_calls"],
                    agg["excluded"],
                ),
            )

        conn.execute("INSERT INTO messages_fts(messages_fts) VALUES ('rebuild')")
        conn.commit()

        # Post-build zero-survivor scan gate across ALL textual columns and ALL rows (including excluded) in messages and sessions
        survivors = Counter(dict.fromkeys(redact.CATEGORIES, 0))
        for row_vals in conn.execute(
            "SELECT msg_id, session_id, source, project_folder, model, role, timestamp_utc, content_redacted, tool_summary, rel_path FROM messages"
        ):
            for col_val in row_vals:
                if col_val:
                    hits = redact.scan_text(str(col_val), custom_re=custom_re)
                    if sum(hits.values()):
                        survivors.update(hits)
        for row_vals in conn.execute(
            "SELECT session_id, source, project_folder, models_used, first_ts, last_ts FROM sessions"
        ):
            for col_val in row_vals:
                if col_val:
                    hits = redact.scan_text(str(col_val), custom_re=custom_re)
                    if sum(hits.values()):
                        survivors.update(hits)

        if sum(survivors.values()) != 0:
            raise RuntimeError(f"Post-build leak check failed with surviving patterns: {dict(survivors)}")
    finally:
        conn.close()

    temp_db.replace(db_path)

    log = {
        "built_utc": datetime.now(timezone.utc).isoformat(),
        "db_path": db_path.as_posix(),
        "sessions": len(sess_agg),
        "messages": sum(a["msg_count"] for a in sess_agg.values()),
        "redactions_applied": dict(redaction_counts),
        "post_scan_survivors": 0,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "issues": {k: dict(v) for k, v in issues.items() if v},
    }
    (index_dir / "corpus_redaction_log.json").write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")
    return log


def search_fts(db_path: Path, query: str, limit: int = 15) -> list[dict[str, Any]]:
    tokens = re.findall(r"[\w-]+", query)
    if not tokens:
        return []
    fts_expr = " OR ".join(f'"{t}"' for t in tokens[:12])
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        sql = """
            SELECT m.msg_id, m.source, m.session_id, m.project_folder, m.role, m.timestamp_utc,
                   substr(m.content_redacted, 1, 320) AS snippet, m.tool_summary,
                   bm25(messages_fts) AS rank
            FROM messages_fts
            JOIN messages m ON m.rowid = messages_fts.rowid
            JOIN sessions s ON s.source = m.source AND s.session_id = m.session_id
            WHERE messages_fts MATCH ? AND m.excluded = 0 AND s.excluded = 0
            ORDER BY rank LIMIT ?
        """
        return [dict(r) for r in db.execute(sql, (fts_expr, limit))]


def read_session(db_path: Path, session_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        sql = """
            SELECT m.msg_id, m.source, m.role, m.timestamp_utc, m.content_redacted, m.tool_summary
            FROM messages m
            JOIN sessions s ON s.source = m.source AND s.session_id = m.session_id
            WHERE m.session_id = ? AND m.excluded = 0 AND s.excluded = 0
            ORDER BY m.rowid LIMIT ?
        """
        return [dict(r) for r in db.execute(sql, (session_id, limit))]


def set_exclusion(db_path: Path, session_id: str, exclude: bool = True) -> int:
    with closing(sqlite3.connect(str(db_path))) as db:
        cur = db.execute("UPDATE sessions SET excluded = ? WHERE session_id = ?", (int(exclude), session_id))
        db.execute("UPDATE messages SET excluded = ? WHERE session_id = ?", (int(exclude), session_id))
        db.commit()
        return cur.rowcount


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Normalize, redact, and index the synced raw archive")
    p_build.add_argument("--data-dir", type=Path, default=None)

    p_search = sub.add_parser("search", help="Search redacted chat history via FTS5 BM25")
    p_search.add_argument("query", type=str)
    p_search.add_argument("--limit", type=int, default=15)
    p_search.add_argument("--data-dir", type=Path, default=None)

    p_read = sub.add_parser("read", help="Read redacted turns from a specific session ID")
    p_read.add_argument("--session", required=True)
    p_read.add_argument("--limit", type=int, default=50)
    p_read.add_argument("--data-dir", type=Path, default=None)

    p_excl = sub.add_parser("exclude", help="Mark or unmark a session ID as excluded from mining & search")
    p_excl.add_argument("--session", required=True)
    p_excl.add_argument("--unexclude", action="store_true")
    p_excl.add_argument("--data-dir", type=Path, default=None)

    args = ap.parse_args()
    data_dir, cfg = paths.load_or_init_config(data_dir=args.data_dir)
    db_path = data_dir / "index" / "history_search.sqlite"

    if args.cmd == "build":
        print(json.dumps(build_index(data_dir, cfg), indent=2))
    elif args.cmd == "search":
        print(json.dumps(search_fts(db_path, args.query, args.limit), indent=2))
    elif args.cmd == "read":
        print(json.dumps(read_session(db_path, args.session, args.limit), indent=2))
    elif args.cmd == "exclude":
        updated = set_exclusion(db_path, args.session, exclude=not args.unexclude)
        print(json.dumps({"session_id": args.session, "excluded": not args.unexclude, "updated_rows": updated}))


if __name__ == "__main__":
    main()
