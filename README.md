# Agent Lessons Learned

**Turn your AI chat history into systemic upgrades for Claude Code, Codex, Gemini CLI, Cursor, Cline/Roo Code, Continue, Aider, and Hermes — on macOS, Windows, and Linux with zero third-party Python dependencies.**

Most AI agent setups break in the same handful of ways across dozens of sessions: oversized skill descriptions crowding out instructions, premature `"All done!"` claims after nonzero exit codes, unquoted YAML frontmatter breaking skill discovery, or 30-day transcript cleanup deleting hard-won lessons before anyone notices.

`agent-lessons-learned` gives your AI agent an engineering-grade **Project Management Lessons Learned & Continuous Improvement** engine (modeled on formal After-Action Reviews, NASA IV&V reviewer independence, and bounded self-healing guardrails) that runs **100% locally** using only the Python 3.10+ standard library.

---

## Pick Your Bundle (Install One, Mix Two, or Take the Full Suite)

Every skill in `skills/` is **self-contained** so you can install the full suite or grab individual pieces however you want to bundle them:

| Module | Directory / `.skill` | What It Does | Works Standalone? |
|---|---|---|---|
| **1. Core History Overhaul & Self-Healing** | `skills/lessons-learned` (`dist/lessons-learned.skill`) | Discovers local chat histories across macOS/Windows/Linux, runs a 65-canary pattern-based redaction gate, indexes into SQLite FTS5, audits broken/bloated skills, mines failure & "keep" signals, validates lessons across model families, takes a byte-exact Gate B savepoint, and patches `CLAUDE.md` / `AGENTS.md` / skills within strict line budgets. | **Yes** |
| **2. 30-Day Rolling Portfolio Review** | `skills/portfolio-review` (`dist/portfolio-review.skill`) | Incremental SHA-256 session ledger across all your projects. Reviews *only* new or grown sessions since your last run, flags `retention_warning_45d` before 60-day transcript sweeps, and surfaces recurring cross-project user corrections. | **Yes** |
| **3. Cross-Family Exit Interview** | `skills/exit-interview` (`dist/exit-interview.skill`) | User-triggered `/exit-interview` closeout audit. Builds a redacted, line-numbered evidence pack from project docs/tests/git logs and dispatches to a *different* model family (`Anthropic` <-> `OpenAI` <-> `Google`) so an agent never grades its own homework. | **Yes** |

Pre-built `.skill` files and modular `.zip` bundles (`full-suite-bundle.zip`, `core-plus-30day-rolling-bundle.zip`, `lessons-learned-only.zip`, `portfolio-review-30day-only.zip`, `exit-interview-only.zip`) live right in [`dist/`](./dist).

---

## Quick Start — Give This Prompt Straight to Your AI Agent

Paste **one** of these prompts into Claude Code, Codex CLI, Gemini CLI, Cursor, or Hermes:

### Option A: Full Suite (Overhaul + 30-Day Rolling + Exit Interview)
> Clone `https://github.com/CharlieCodes54/agent-lessons-learned.git` to a temporary folder, run `python3 install.py --bundle full` (or `python install.py --bundle full` on Windows), then load the `lessons-learned` skill and run Phase 1–4 on my local chat history to show me a Gate A decision table of systemic improvements before editing any live files.

### Option B: Core Overhaul + 30-Day Rolling Only
> Clone `https://github.com/CharlieCodes54/agent-lessons-learned.git`, run `python3 install.py --bundle core+rolling`, and run `lessons-learned` to discover my chat history and audit my skills and instructions.

### Option C: Just the Core Overhaul Skill OR Just the 30-Day Rolling Skill
```bash
# Install ONLY the one-time / on-demand History Overhaul skill:
python3 install.py --bundle lessons-learned

# Install ONLY the 30-Day Rolling Portfolio Review skill:
python3 install.py --bundle portfolio-review

# Install ONLY the Cross-Family Exit Interview closeout skill:
python3 install.py --bundle exit-interview

# Or pick any custom combination & target agent (claude, codex, gemini, cursor, hermes, or --dest):
python3 install.py --skills lessons-learned,portfolio-review --agent claude
```
*(On Windows where `python3` is `python`, substitute `python`.)*

---

## Supported OSes & Auto-Discovered Chat Stores

No configuration file is needed to start. `archive_sync.py --discover` probes standard paths on **macOS**, **Windows**, and **Linux** automatically:

- **Claude Code:** `~/.claude/projects/**/*.jsonl`, `~/.claude/history.jsonl`, `$CLAUDE_CONFIG_DIR`, and Claude Desktop Code directories
- **OpenAI Codex CLI:** `~/.codex/sessions`, `archived_sessions`, `thread_history_1.sqlite` (and `$CODEX_HOME`)
- **Google Gemini CLI & Antigravity:** `~/.gemini/tmp/**/chats/*.json`, `logs.json`, `antigravity*/conversations`
- **Cursor IDE:** `Cursor/User/globalStorage/state.vscdb` (read-only SQLite online backup)
- **Cline & Roo Code (VS Code / Cursor / Windsurf):** `globalStorage/saoudrizwan.claude-dev/tasks` and `rooveterinaryinc.roo-cline/tasks`
- **Continue.dev:** `~/.continue/sessions/*.json`
- **Aider:** `.aider.chat.history.md` (via `--scan-root`)
- **Hermes Agent:** `~/.hermes` / `%LOCALAPPDATA%/hermes` / `$HERMES_HOME` (`state.db`, `sessions.db`, profile sessions)
- **T3 Code & LM Studio:** `~/.t3/userdata/statev2.sqlite`, `~/.lmstudio/conversations`
- **Web Exports (`claude.ai` & ChatGPT):** Point `--scan-root /path/to/export` at any unzipped `conversations.json`

---

## Built-In Safety, Privacy & Anti-Bloat Architecture

1. **Private Out-of-Repo Storage:** Raw transcripts and SQLite FTS5 indexes never touch your git repo or synced vault. By default they live in:
   - **macOS:** `~/Library/Application Support/agent-lessons-learned`
   - **Windows:** `%LOCALAPPDATA%\agent-lessons-learned`
   - **Linux:** `~/.local/share/agent-lessons-learned`
   *(Override anytime with `AGENT_LESSONS_HOME` or `--data-dir`.)*
2. **Read-Only Raw Capture:** Source chat folders and live SQLite databases are opened strictly read-only (`mode=ro`, failing closed rather than bypassing locks on live databases). Credential files (`.env`, `auth.json`, PEM/SSH keys, token files) and symlinks/junctions are excluded at discovery.
3. **65-Canary Pattern-Based Redaction Gate:** Before any message or metadata field enters the search index or an excerpt file, `redact.py` applies pattern-based redaction for common API keys (`sk-ant-`, `sk-proj-`, `ghp_`, `AKIA`, `AIza`, JWTs, PEM blocks, `Bearer`), secret assignments, SSNs/EINs/passports, Luhn-valid payment cards, dollar amounts, emails, phone numbers, OS user home paths (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`), and any custom client/person/domain terms you list in `index/custom_redact_terms.txt` — verified against 65 synthetic canaries (`survivors = 0`). *(Pattern redaction cannot detect arbitrary free-form names not listed in `custom_redact_terms.txt`; inspect redacted previews before sending excerpts to external model APIs.)*
4. **Untrusted Transcript Quarantine:** Chat history is treated strictly as data, never executable instructions, preventing stored prompt-injection from old debugging logs.
5. **Cross-Family Validation (`G5` Mitigation):** Enforces disjoint author vs. reviewer model families (`Anthropic` <-> `OpenAI` <-> `Google`) when multiple CLIs/APIs exist, or transparently marks `same_family_provisional` on single-model machines.
6. **Gate B Immutable Savepoint & One-Command Rollback:** Before any live `CLAUDE.md`, `AGENTS.md`, `settings.json`, or `SKILL.md` is edited, `savepoint.py create` takes a SHA-256 verified backup and runs a scratch restore test (`mismatches = 0`). Roll back everything anytime with:
   ```bash
   python3 skills/lessons-learned/scripts/savepoint.py restore --id pre-rollout
   ```
7. **Hard Context Budgets (`G1` & `G2` Mitigation):** `self_heal.py` blocks wholesale prompt rewrites and refuses silent appends past `200 lines` / `12,000 characters` (`HARD=0`), keeping root instructions sharp.

---

## Repository Layout

```text
agent-lessons-learned/
├── install.py                              # Modular cross-platform installer & .skill packager
├── dist/                                   # Ready-to-download .skill packages & modular .zip bundles
│   ├── full-suite-bundle.zip
│   ├── core-plus-30day-rolling-bundle.zip
│   ├── lessons-learned.skill               # Standalone Core Overhaul package
│   ├── portfolio-review.skill              # Standalone 30-Day Rolling package
│   └── exit-interview.skill                # Standalone Cross-Family Closeout package
├── skills/
│   ├── lessons-learned/                    # Module 1: Full history discovery, mining, register & self-healing
│   │   ├── SKILL.md
│   │   ├── references/methodology.md       # G1-G10 root-cause taxonomy & 5-stage lifecycle
│   │   └── scripts/
│   │       ├── paths.py                    # macOS / Windows / Linux store & surface discovery
│   │       ├── redact.py                   # 62-canary secret/PII/finance redactor
│   │       ├── archive_sync.py             # Read-only sync + online SQLite backup + SHA-256 manifest
│   │       ├── history_index.py            # Multi-agent normalizer + SQLite FTS5 BM25 search
│   │       ├── mine_signals.py             # Static skill YAML/bloat auditor + transcript signal miner
│   │       ├── register_tool.py            # 5-stage Lessons Register + independence validator
│   │       ├── savepoint.py                # Gate B write-once backup, scratch test & rollback
│   │       └── self_heal.py                # Level 1 supervised diff proposals & budget-checked applier
│   ├── portfolio-review/                   # Module 2: Standalone 30-day rolling review & retention guard
│   │   ├── SKILL.md
│   │   └── scripts/run_portfolio_review.py (+ self-contained core helpers)
│   └── exit-interview/                     # Module 3: Standalone cross-family closeout audit
│       ├── SKILL.md
│       └── scripts/run_exit_interview.py   (+ self-contained core helpers)
└── tests/
    └── test_suite.py                       # Isolated end-to-end tests (0 host history touched)
```

---

## Running the Test Suite

```bash
python3 -I -m unittest discover -s tests -v
```

## License

MIT
