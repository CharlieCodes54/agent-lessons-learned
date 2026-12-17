"""Cross-platform path discovery and workspace configuration for agent-lessons-learned.

Zero third-party dependencies. Supports macOS, Windows, and Linux across:
- Claude Code (~/.claude, CLAUDE_CONFIG_DIR)
- OpenAI Codex CLI (~/.codex, CODEX_HOME)
- Google Gemini CLI (~/.gemini)
- Cursor IDE (Cursor globalStorage/workspaceStorage SQLite state.vscdb)
- Cline / Roo Code VS Code extensions (tasks/ JSON logs)
- Continue.dev (~/.continue/sessions)
- Aider (.aider.chat.history.md)
- Hermes Agent (HERMES_HOME / ~/.hermes / %LOCALAPPDATA%/hermes)
- T3 Code (~/.t3/userdata/statev2.sqlite)
- LM Studio (~/.lmstudio/conversations or custom path)
- Exported ZIP/JSON archives (claude.ai data export, ChatGPT export)
"""
from __future__ import annotations

import json
import os
import platform
import stat
import sys
from pathlib import Path
from typing import Any

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def is_entry_link(p: Path) -> bool:
    """Return True if `p` itself (not system OS ancestors like macOS /var -> /private/var) is a symlink, junction, or reparse point."""
    try:
        if p.is_symlink():
            return True
        if hasattr(p, "is_junction") and p.is_junction():
            return True
        st = os.lstat(p)
        if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    except OSError:
        return False
    return False


def is_reparse_or_link(p: Path, stop_at: Path | None = None) -> bool:
    """Return True if `p` (or any ancestor strictly below `stop_at` / system root) is a symlink, junction, or Windows reparse point.

    When `stop_at` is omitted, checks `p` itself plus any non-OS-system ancestor (skipping macOS standard `/var`, `/tmp`, `/etc`
    root symlinks into `/private/*` so temporary directories and `/var/folders` work natively on macOS).
    """
    macos_system_links = {Path("/var"), Path("/tmp"), Path("/etc")}
    stop_resolved = stop_at.resolve() if stop_at else None
    for part in (p, *p.parents):
        if stop_at is not None:
            if part == stop_at:
                break
            try:
                if part.resolve() == stop_resolved:
                    break
            except OSError:
                pass
        if part in macos_system_links:
            continue
        if is_entry_link(part):
            return True
    return False


def portable_path_str(p: str) -> str:
    """Convert local user-home paths (including Windows 8.3 short paths) to portable `~/...` without leaking OS usernames."""
    raw = p.strip()
    if raw.startswith("~"):
        return raw.replace("\\", "/")
    try:
        home_posix = Path.home().resolve().as_posix()
    except OSError:
        return raw
    norm = raw.replace("\\", "/")
    # Resolve existing paths (or their nearest existing ancestor) so Windows 8.3 short names (RUNNER~1) normalize cleanly
    try:
        cand = Path(raw)
        if cand.is_absolute():
            if cand.exists():
                norm = cand.resolve().as_posix()
            elif cand.parent.exists():
                norm = (cand.parent.resolve() / cand.name).as_posix()
    except OSError:
        pass
    if norm.casefold() == home_posix.casefold():
        return "~"
    if norm.casefold().startswith(home_posix.casefold() + "/"):
        return "~/" + norm[len(home_posix) + 1 :]
    return norm


def get_os_kind() -> str:
    """Return normalized OS identifier: 'macos', 'windows', or 'linux'."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows":
        return "windows"
    return "linux"


def default_data_home() -> Path:
    """Return an OS-idiomatic, private local directory outside synced cloud/git folders.

    Override anytime with AGENT_LESSONS_HOME or --data-dir.
    - macOS: ~/Library/Application Support/agent-lessons-learned
    - Windows: %LOCALAPPDATA%/agent-lessons-learned (fallback ~/AppData/Local/agent-lessons-learned)
    - Linux: $XDG_DATA_HOME/agent-lessons-learned (fallback ~/.local/share/agent-lessons-learned)
    """
    env_override = os.environ.get("AGENT_LESSONS_HOME")
    if env_override:
        return Path(env_override).expanduser().resolve()

    home = Path.home()
    kind = get_os_kind()
    if kind == "macos":
        return (home / "Library" / "Application Support" / "agent-lessons-learned").resolve()
    if kind == "windows":
        local_app = os.environ.get("LOCALAPPDATA")
        base = Path(local_app) if local_app else (home / "AppData" / "Local")
        return (base / "agent-lessons-learned").resolve()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else (home / ".local" / "share")
    return (base / "agent-lessons-learned").resolve()


def vscode_global_storage_roots() -> list[tuple[str, Path]]:
    """Return candidate VS Code / Cursor / Windsurf User storage directories across OSes."""
    home = Path.home()
    kind = get_os_kind()
    editors = ["Code", "Cursor", "Windsurf", "VSCodium"]
    roots: list[tuple[str, Path]] = []
    if kind == "macos":
        base = home / "Library" / "Application Support"
    elif kind == "windows":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else (home / "AppData" / "Roaming")
    else:
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
        base = Path(xdg_cfg) if xdg_cfg else (home / ".config")

    for ed in editors:
        p = base / ed / "User"
        if p.is_dir():
            roots.append((ed.lower(), p))
    return roots


def candidate_history_sources(extra_roots: list[Path] | None = None) -> list[dict[str, Any]]:
    """Probe standard macOS, Windows, and Linux paths for AI agent chat histories.

    Returns a list of discovered source descriptors:
      {
        "name": str,
        "kind": str,          # parser driver key
        "path": str,          # resolved path string
        "subpath": str,       # destination subpath under raw/<name>/
        "pick_regex": str | None,
      }
    """
    home = Path.home()
    kind = get_os_kind()
    candidates: list[tuple[str, str, Path, str, str | None]] = []

    # 1. Claude Code (~/.claude or $CLAUDE_CONFIG_DIR)
    claude_dirs: list[tuple[str, Path]] = []
    env_claude = os.environ.get("CLAUDE_CONFIG_DIR")
    if env_claude:
        claude_dirs.append(("claude-code-env", Path(env_claude).expanduser()))
    claude_dirs.append(("claude-code", home / ".claude"))
    if kind == "macos":
        claude_dirs.append(("claude-desktop-code", home / "Library" / "Application Support" / "Claude" / "claude-code"))
    elif kind == "windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            claude_dirs.append(("claude-desktop-code", Path(appdata) / "Claude" / "claude-code"))

    seen_claude: set[Path] = set()
    for label, cdir in claude_dirs:
        try:
            rc = cdir.resolve()
        except OSError:
            continue
        if rc in seen_claude or not rc.is_dir():
            continue
        seen_claude.add(rc)
        if (rc / "projects").is_dir():
            candidates.append((label, "claude-code", rc / "projects", "projects", r"\.jsonl$"))
        if (rc / "history.jsonl").is_file():
            candidates.append((label, "claude-prompts", rc / "history.jsonl", "history.jsonl", None))

    # 2. OpenAI Codex CLI (~/.codex or $CODEX_HOME)
    codex_home = Path(os.environ.get("CODEX_HOME", str(home / ".codex"))).expanduser()
    if codex_home.is_dir():
        for sub in ("sessions", "archived_sessions"):
            if (codex_home / sub).is_dir():
                candidates.append(("codex", "codex", codex_home / sub, sub, None))
        for fname in ("session_index.jsonl", "thread_history_1.sqlite", "state_5.sqlite"):
            if (codex_home / fname).is_file():
                candidates.append(("codex", "codex", codex_home / fname, fname, None))

    # 3. Google Gemini CLI & Antigravity (~/.gemini)
    gemini_home = home / ".gemini"
    if gemini_home.is_dir():
        if (gemini_home / "tmp").is_dir():
            candidates.append(("gemini-cli", "gemini-cli", gemini_home / "tmp", "tmp", r"(^|/)chats/|(^|/)logs\.json$"))
        for sub in ("antigravity", "antigravity-cli", "antigravity-ide"):
            conv = gemini_home / sub / "conversations"
            if conv.is_dir():
                candidates.append(("antigravity", "antigravity", conv, f"{sub}/conversations", None))
            hist = gemini_home / sub / "history.jsonl"
            if hist.is_file():
                candidates.append(("antigravity", "antigravity", hist, f"{sub}/history.jsonl", None))

    # 4. Hermes Agent
    hermes_roots: list[Path] = []
    if os.environ.get("HERMES_HOME"):
        hermes_roots.append(Path(os.environ["HERMES_HOME"]).expanduser())
    hermes_roots.append(home / ".hermes")
    if kind == "windows":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            hermes_roots.append(Path(local_app) / "hermes")
    elif kind == "macos":
        hermes_roots.append(home / "Library" / "Application Support" / "hermes")

    seen_hermes: set[Path] = set()
    for hroot in hermes_roots:
        try:
            rh = hroot.resolve()
        except OSError:
            continue
        if rh in seen_hermes or not rh.is_dir():
            continue
        seen_hermes.add(rh)
        for db_name in ("state.db", "sessions.db"):
            if (rh / db_name).is_file():
                candidates.append(("hermes", "hermes", rh / db_name, db_name, None))
        if (rh / "sessions").is_dir():
            candidates.append(("hermes", "hermes", rh / "sessions", "sessions", r"\.(jsonl|json)$"))
        profiles_dir = rh / "profiles"
        if profiles_dir.is_dir():
            for prof in sorted(profiles_dir.iterdir()):
                if not prof.is_dir():
                    continue
                for db_name in ("state.db", "sessions.db"):
                    if (prof / db_name).is_file():
                        candidates.append((f"hermes-{prof.name}", "hermes", prof / db_name, db_name, None))
                if (prof / "sessions").is_dir():
                    candidates.append((f"hermes-{prof.name}", "hermes", prof / "sessions", "sessions", r"\.(jsonl|json)$"))

    # 5. Cursor / VS Code extensions (Cline, Roo Code, Cursor Composer)
    for ed_name, user_dir in vscode_global_storage_roots():
        gstore = user_dir / "globalStorage"
        if ed_name == "cursor" and (gstore / "state.vscdb").is_file():
            candidates.append(("cursor", "cursor-vscdb", gstore / "state.vscdb", "globalStorage/state.vscdb", None))
        for ext_id, label in [
            ("saoudrizwan.claude-dev", f"cline-{ed_name}"),
            ("rooveterinaryinc.roo-cline", f"roo-code-{ed_name}"),
        ]:
            tasks_dir = gstore / ext_id / "tasks"
            if tasks_dir.is_dir():
                candidates.append((label, "cline", tasks_dir, "tasks", r"(ui_messages|api_conversation_history)\.json$"))

    # 6. Continue.dev (~/.continue/sessions)
    cont_dir = home / ".continue" / "sessions"
    if cont_dir.is_dir():
        candidates.append(("continue", "continue", cont_dir, "sessions", r"\.json$"))

    # 7. T3 Code (~/.t3/userdata/statev2.sqlite)
    t3_db = home / ".t3" / "userdata" / "statev2.sqlite"
    if t3_db.is_file():
        candidates.append(("t3-threads", "t3-threads", t3_db, "statev2.sqlite", None))

    # 8. LM Studio (~/.lmstudio/conversations or ~/.cache/lm-studio/conversations)
    for lms in (home / ".lmstudio" / "conversations", home / ".cache" / "lm-studio" / "conversations"):
        if lms.is_dir():
            candidates.append(("lmstudio", "lmstudio", lms, "conversations", r"\.json$"))
            break

    # 9. OMP & Backboard
    if (home / ".omp" / "agent" / "sessions").is_dir():
        candidates.append(("omp", "omp", home / ".omp" / "agent" / "sessions", "sessions", None))
    if (home / ".omp" / "agent" / "history.db").is_file():
        candidates.append(("omp", "omp", home / ".omp" / "agent" / "history.db", "history.db", None))
    if (home / ".backboard" / "sessions").is_dir():
        candidates.append(("backboard", "backboard", home / ".backboard" / "sessions", "sessions", None))

    # 10. Extra user-provided scan roots (for custom drives, Aider histories, or exported ZIPs/folders)
    for idx, root in enumerate(extra_roots or []):
        rpath = root.expanduser()
        if not rpath.exists():
            continue
        rres = rpath.resolve()
        if rres.is_file() and rres.name == ".aider.chat.history.md":
            candidates.append((f"aider-{idx}", "aider", rres, rres.name, None))
        elif rres.is_file() and rres.suffix.lower() in (".json", ".jsonl"):
            candidates.append((f"export-{idx}", "generic-export", rres, rres.name, None))
        elif rres.is_dir():
            if (rres / "projects").is_dir() and any((rres / "projects").rglob("*.jsonl")):
                candidates.append((f"claude-custom-{idx}", "claude-code", rres / "projects", "projects", r"\.jsonl$"))
                if (rres / "history.jsonl").is_file():
                    candidates.append((f"claude-custom-{idx}", "claude-prompts", rres / "history.jsonl", "history.jsonl", None))
            elif (rres / "conversations.json").is_file():
                candidates.append((f"web-export-{idx}", "web-export", rres / "conversations.json", "conversations.json", None))
            else:
                candidates.append((f"custom-{idx}", "generic-dir", rres, "files", r"\.(jsonl|json|md)$"))

    discovered: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for name, driver, p, sub, pick in candidates:
        try:
            rp = p.resolve().as_posix()
        except OSError:
            continue
        if (name, rp) in seen_pairs:
            continue
        seen_pairs.add((name, rp))
        discovered.append({
            "name": name,
            "kind": driver,
            "path": rp,
            "subpath": sub,
            "pick_regex": pick,
        })
    return discovered


def candidate_instruction_surfaces(project_roots: list[Path] | None = None) -> list[dict[str, Any]]:
    """Discover live AI agent instruction files, hooks, and skills directories for savepoints & audits."""
    home = Path.home()
    surfaces: list[dict[str, Any]] = []

    global_checks = [
        ("claude-global", home / ".claude", ["CLAUDE.md", "settings.json"], ["skills", "commands", "agents", "hooks"]),
        ("codex-global", home / ".codex", ["AGENTS.md", "config.toml", "hooks.json"], ["skills"]),
        ("gemini-global", home / ".gemini", ["GEMINI.md", "settings.json"], ["agents", "skills"]),
        ("agents-global", home / ".agents", [], ["skills"]),
        ("cursor-global", home / ".cursor", [], ["rules", "skills"]),
    ]
    env_claude = os.environ.get("CLAUDE_CONFIG_DIR")
    if env_claude:
        global_checks.insert(0, ("claude-env", Path(env_claude).expanduser(), ["CLAUDE.md", "settings.json"], ["skills", "commands", "agents", "hooks"]))

    seen: set[Path] = set()
    for label, root, files, dirs in global_checks:
        try:
            rr = root.resolve()
        except OSError:
            continue
        if rr in seen or not rr.is_dir():
            continue
        seen.add(rr)
        found_files = [f for f in files if (rr / f).is_file()]
        found_dirs = [d for d in dirs if (rr / d).is_dir()]
        surfaces.append({
            "name": label,
            "scope": "global",
            "root": rr.as_posix(),
            "files": found_files,
            "dirs": found_dirs,
        })

    for idx, proot in enumerate(project_roots or []):
        try:
            pr = proot.expanduser().resolve()
        except OSError:
            continue
        if not pr.is_dir() or pr in seen:
            continue
        seen.add(pr)
        pfiles = [
            f for f in (
                "CLAUDE.md", ".claude/CLAUDE.md", ".claude/settings.json",
                "AGENTS.md", "GEMINI.md", ".cursorrules",
                ".github/copilot-instructions.md", ".windsurfrules",
            )
            if (pr / f).is_file()
        ]
        pdirs = [
            d for d in (".claude/skills", ".claude/commands", ".claude/agents", ".agents/skills", ".cursor/rules")
            if (pr / d).is_dir()
        ]
        surfaces.append({
            "name": f"project-{pr.name or idx}",
            "scope": "project",
            "root": pr.as_posix(),
            "files": pfiles,
            "dirs": pdirs,
        })
    return surfaces


def load_or_init_config(
    data_dir: Path | None = None,
    extra_scan_roots: list[Path] | None = None,
    project_roots: list[Path] | None = None,
    refresh: bool = False,
) -> tuple[Path, dict[str, Any]]:
    """Load config.json from data_dir, merging new project/scan roots or refreshing while preserving user sources."""
    root = (data_dir.expanduser().resolve() if data_dir else default_data_home())
    root.mkdir(parents=True, exist_ok=True)
    cfg_path = root / "config.json"

    existing: dict[str, Any] | None = None
    if cfg_path.is_file():
        existing = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not refresh and not extra_scan_roots and not project_roots:
            return root, existing

    if existing and not refresh:
        # Merge any newly requested project_roots or extra_scan_roots into existing config without wiping isolated setups
        changed = False
        known_src = {(s["name"], s["path"]) for s in existing.get("sources", [])}
        if extra_scan_roots:
            for s in candidate_history_sources(extra_scan_roots):
                if (s["name"], s["path"]) not in known_src and any(
                    Path(s["path"]).is_relative_to(r.expanduser().resolve()) or Path(s["path"]) == r.expanduser().resolve()
                    for r in extra_scan_roots if r.expanduser().exists()
                ):
                    existing.setdefault("sources", []).append(s)
                    known_src.add((s["name"], s["path"]))
                    changed = True
        if project_roots:
            known_surf = {s["root"] for s in existing.get("surfaces", [])}
            for surf in candidate_instruction_surfaces(project_roots):
                if surf["scope"] == "project" and surf["root"] not in known_surf:
                    existing.setdefault("surfaces", []).append(surf)
                    known_surf.add(surf["root"])
                    changed = True
        if changed:
            tmp = cfg_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            tmp.replace(cfg_path)
        return root, existing

    fresh_sources = candidate_history_sources(extra_scan_roots)
    fresh_surfaces = candidate_instruction_surfaces(project_roots)
    if existing and refresh:
        # Preserve existing customized entries first so user overrides (pick_regex, files, dirs) are never clobbered
        kept_sources: list[dict[str, Any]] = [
            old_s for old_s in existing.get("sources", []) if Path(old_s["path"]).exists()
        ]
        seen_s = {(s["name"], s["path"]) for s in kept_sources}
        for fs in fresh_sources:
            if (fs["name"], fs["path"]) not in seen_s:
                kept_sources.append(fs)
                seen_s.add((fs["name"], fs["path"]))
        fresh_sources = kept_sources

        kept_surfaces: list[dict[str, Any]] = [
            old_u for old_u in existing.get("surfaces", []) if Path(old_u["root"]).exists()
        ]
        seen_u = {u["root"] for u in kept_surfaces}
        for fu in fresh_surfaces:
            if fu["root"] not in seen_u:
                kept_surfaces.append(fu)
                seen_u.add(fu["root"])
        fresh_surfaces = kept_surfaces

    cfg = {
        "schema_version": 1,
        "os": get_os_kind(),
        "data_dir": root.as_posix(),
        "sources": fresh_sources,
        "surfaces": fresh_surfaces,
    }
    tmp = cfg_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(cfg_path)
    return root, cfg
