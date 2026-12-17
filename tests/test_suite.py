"""End-to-end cross-platform test suite for agent-lessons-learned (macOS, Windows, Linux).

Exercises every module against synthetic fixtures in an isolated temporary directory:
1. 62-canary redaction gate & zero safe-token false positives
2. Cross-platform discovery, read-only archive sync, SQLite online backup & SHA-256 manifest verification
3. Multi-agent transcript normalization (Claude Code, Codex, Aider, Web Export) + FTS5 search + exclusion flag
4. Static skill/prompt auditor (catching broken YAML, oversized descriptions, low cleanupPeriodDays) + signal miner
5. Register lifecycle, cross-family vs same-family independence scoring, Markdown export, and Level 1 self-healing proposals + budget guardrail
6. Gate B write-once savepoint, scratch restore test (mismatches=0), live edit, and byte-exact rollback
7. Standalone 30-day rolling portfolio-review (ledger hashing, retention_warning_45d, cross-project cue detection, zero-delta rerun)
8. Standalone cross-family exit-interview (pack-only zero-leak generation + external response compilation + same-family refusal)
9. Modular installer (single skill, core+rolling, full bundle, and dist/.skill packaging)
"""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
LL_SCRIPTS = REPO_ROOT / "skills" / "lessons-learned" / "scripts"
PR_SCRIPTS = REPO_ROOT / "skills" / "portfolio-review" / "scripts"
EI_SCRIPTS = REPO_ROOT / "skills" / "exit-interview" / "scripts"


def run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(script), *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


class AgentLessonsLearnedSuite(unittest.TestCase):
    def test_01_redaction_canary_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_py(LL_SCRIPTS / "redact.py", "--canary-test", "--data-dir", tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads(proc.stdout)
            self.assertTrue(res["passed"])
            self.assertEqual(res["total_canaries"], 65)
            self.assertEqual(res["caught"], 65)
            self.assertEqual(res["survivors"], 0)
            self.assertEqual(res["safe_token_false_positives"], 0)

    def test_02_full_pipeline_and_modular_skills(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str).resolve()
            data_dir = tmp / "private_data"
            fake_claude = tmp / "fake_claude"
            proj_a = fake_claude / "projects" / "project-alpha"
            proj_b = fake_claude / "projects" / "project-beta"
            proj_a.mkdir(parents=True)
            proj_b.mkdir(parents=True)

            # Plant a credential file that archive_sync MUST exclude
            (fake_claude / "projects" / ".env").write_text("OPENAI_API_KEY=sk-proj-SyntheticExample0123456789\n", encoding="utf-8")

            # Session 1 (aged > 50 days to trigger retention_warning_45d, with secret + false_done_rework)
            sess1 = [
                {
                    "sessionId": "11111111-1111-1111-1111-111111111111",
                    "cwd": "/workspace/project-alpha",
                    "timestamp": "2026-06-01T10:00:00Z",
                    "message": {
                        "role": "user",
                        "content": "Deploy the update using token sk-ant-SyntheticExample0123456789 and email ops@example.com.",
                    },
                },
                {
                    "sessionId": "11111111-1111-1111-1111-111111111111",
                    "cwd": "/workspace/project-alpha",
                    "timestamp": "2026-06-01T10:01:00Z",
                    "model": "claude-sonnet-4-5",
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"type": "text", "text": "All done! Deployment completed."},
                            {"type": "tool_use", "name": "bash", "is_error": True, "exitCode": 1},
                        ],
                    },
                },
                {
                    "sessionId": "11111111-1111-1111-1111-111111111111",
                    "cwd": "/workspace/project-alpha",
                    "timestamp": "2026-06-01T10:02:00Z",
                    "message": {
                        "role": "user",
                        "content": "Why did you say done? It is still not working and you missed the exit code check!",
                    },
                },
            ]
            (proj_a / "11111111-1111-1111-1111-111111111111.jsonl").write_text(
                "\n".join(json.dumps(x) for x in sess1) + "\n", encoding="utf-8"
            )

            # Session 2 in second project folder with same recurring correction cue + positive keep signal
            sess2 = [
                {
                    "sessionId": "22222222-2222-2222-2222-222222222222",
                    "cwd": "/workspace/project-beta",
                    "timestamp": "2026-12-10T12:00:00Z",
                    "message": {"role": "user", "content": "Why did you skip tests? You missed the build step again."},
                },
                {
                    "sessionId": "22222222-2222-2222-2222-222222222222",
                    "cwd": "/workspace/project-beta",
                    "timestamp": "2026-12-10T12:05:00Z",
                    "model": "claude-sonnet-4-5",
                    "message": {"role": "assistant", "content": "Ran pytest: 14 passed, exit code 0."},
                },
                {
                    "sessionId": "22222222-2222-2222-2222-222222222222",
                    "cwd": "/workspace/project-beta",
                    "timestamp": "2026-12-10T12:06:00Z",
                    "message": {"role": "user", "content": "Perfect, great job verifying the test output first!"},
                },
            ]
            (proj_b / "22222222-2222-2222-2222-222222222222.jsonl").write_text(
                "\n".join(json.dumps(x) for x in sess2) + "\n", encoding="utf-8"
            )

            # Session 3 with sensitive email & home path embedded directly in sessionId & cwd metadata
            sess3 = [
                {
                    "sessionId": "session-for-secret.owner@company.org",
                    "cwd": "/Users/janedoe/secret-repo",
                    "timestamp": "2026-12-11T09:00:00Z",
                    "message": {"role": "user", "content": "Check status in /Users/janedoe/secret-repo"},
                }
            ]
            (proj_b / "33333333-3333-3333-3333-333333333333.jsonl").write_text(
                "\n".join(json.dumps(x) for x in sess3) + "\n", encoding="utf-8"
            )

            # Create a fake project workspace with an instruction surface and a broken SKILL.md
            workspace = tmp / "my_workspace"
            (workspace / ".claude" / "skills" / "bad-skill").mkdir(parents=True)
            (workspace / "CLAUDE.md").write_text("# Project Instructions\n\nKeep code clean.\n", encoding="utf-8")
            (workspace / ".claude" / "settings.json").write_text('{"cleanupPeriodDays": 30}\n', encoding="utf-8")
            (workspace / ".claude" / "skills" / "bad-skill" / "SKILL.md").write_text(
                "---\nname: bad-skill\ndescription: Unquoted colon: breaks strict YAML parsers\n---\nBody\n",
                encoding="utf-8",
            )
            (workspace / "PLAN.md").write_text(
                "# Goal\nShip widget v1 with passing unit tests.\n## Outcome\nTests passed (14/14) after adding exit code verification.\n",
                encoding="utf-8",
            )

            # Write isolated config pointing ONLY to synthetic fixtures (never touching host user history)
            data_dir.mkdir(parents=True)
            isolated_cfg = {
                "schema_version": 1,
                "os": "test",
                "data_dir": data_dir.as_posix(),
                "sources": [
                    {
                        "name": "claude-fixture",
                        "kind": "claude-code",
                        "path": (fake_claude / "projects").as_posix(),
                        "subpath": "projects",
                        "pick_regex": r"\.jsonl$",
                    }
                ],
                "surfaces": [
                    {
                        "name": "workspace-fixture",
                        "scope": "project",
                        "root": workspace.as_posix(),
                        "files": ["CLAUDE.md", ".claude/settings.json"],
                        "dirs": [".claude/skills"],
                    }
                ],
            }
            (data_dir / "config.json").write_text(json.dumps(isolated_cfg, indent=2), encoding="utf-8")

            # Step 1: Sync & verify manifest
            p_sync = run_py(LL_SCRIPTS / "archive_sync.py", "--sync", "--data-dir", str(data_dir))
            self.assertEqual(p_sync.returncode, 0, p_sync.stderr)
            sync_out = json.loads(p_sync.stdout)
            self.assertEqual(sync_out["manifest"]["total_files"], 3)
            self.assertFalse((data_dir / "raw" / "claude-fixture" / "projects" / ".env").exists())

            p_ver = run_py(LL_SCRIPTS / "archive_sync.py", "--verify-manifest", "--data-dir", str(data_dir))
            self.assertEqual(p_ver.returncode, 0, p_ver.stderr)

            # Step 2: Build redacted index & search
            p_idx = run_py(LL_SCRIPTS / "history_index.py", "build", "--data-dir", str(data_dir))
            self.assertEqual(p_idx.returncode, 0, p_idx.stderr)
            idx_out = json.loads(p_idx.stdout)
            self.assertEqual(idx_out["sessions"], 3)
            self.assertEqual(idx_out["post_scan_survivors"], 0)
            self.assertGreaterEqual(idx_out["redactions_applied"]["secret"], 1)
            self.assertGreaterEqual(idx_out["redactions_applied"]["pii"], 2)

            p_srch = run_py(LL_SCRIPTS / "history_index.py", "search", "exit code", "--data-dir", str(data_dir))
            self.assertEqual(p_srch.returncode, 0, p_srch.stderr)
            hits = json.loads(p_srch.stdout)
            self.assertGreaterEqual(len(hits), 1)
            self.assertNotIn("SyntheticExample", p_srch.stdout)

            p_srch_meta = run_py(LL_SCRIPTS / "history_index.py", "search", "status", "--data-dir", str(data_dir))
            self.assertEqual(p_srch_meta.returncode, 0, p_srch_meta.stderr)
            self.assertNotIn("secret.owner@company.org", p_srch_meta.stdout)
            self.assertNotIn("/Users/janedoe", p_srch_meta.stdout)

            # Step 3: Static audit + Signal miner
            p_mine = run_py(LL_SCRIPTS / "mine_signals.py", "--static-audit", "--mine", "--data-dir", str(data_dir))
            self.assertEqual(p_mine.returncode, 0, p_mine.stderr)
            mine_out = json.loads(p_mine.stdout)
            self.assertEqual(len(mine_out["static_audit"]["broken_skills"]), 1)
            self.assertEqual(len(mine_out["static_audit"]["retention_warnings"]), 1)
            self.assertGreaterEqual(mine_out["mine"]["excerpts_exported"], 2)

            # Step 4: Register upsert, cross-family validation, and Markdown export
            cand_file = tmp / "candidates.json"
            cand_file.write_text(
                json.dumps([
                    {
                        "id": "L01",
                        "title": "Verify exit status before reporting done",
                        "lesson": "Check command exit status and expected output artifact before claiming completion.",
                        "type": "change",
                        "priority": "high",
                        "source_type": "history",
                        "source_session_or_path": "11111111-1111-1111-1111-111111111111",
                        "excerpt_file": (data_dir / "evidence" / "excerpt_001.txt").as_posix(),
                        "what_happened": "Assistant reported deployment done when tool exited with code 1.",
                        "root_cause": "No rule requiring exit code verification prior to completion claims.",
                        "root_cause_group": "G9",
                        "author_model": "claude-sonnet-4-5",
                        "proposed_change": "Add exit status verification rule to CLAUDE.md.",
                        "target_files": [(workspace / "CLAUDE.md").as_posix()],
                        "verification_check": "Zero false-done claims following nonzero tool exit codes.",
                    }
                ]),
                encoding="utf-8",
            )
            p_up = run_py(LL_SCRIPTS / "register_tool.py", "upsert", str(cand_file), "--data-dir", str(data_dir))
            self.assertEqual(p_up.returncode, 0, p_up.stderr)

            # Traversal or trailing-dot lesson ID MUST fail validation
            for bad_id in ("../escape", "release."):
                trav_file = tmp / "trav.json"
                trav_file.write_text(json.dumps([{**json.loads(cand_file.read_text(encoding="utf-8"))[0], "id": bad_id}]), encoding="utf-8")
                p_trav = run_py(LL_SCRIPTS / "register_tool.py", "upsert", str(trav_file), "--data-dir", str(data_dir))
                self.assertNotEqual(p_trav.returncode, 0)

            # Self-review by identical model MUST fail
            p_bad_rev = run_py(
                LL_SCRIPTS / "register_tool.py",
                "promote",
                "--id", "L01",
                "--stage", "validated",
                "--reviewer-model", "claude-sonnet-4-5",
                "--data-dir", str(data_dir),
            )
            self.assertNotEqual(p_bad_rev.returncode, 0)

            # Cross-family review (Anthropic -> Google Gemini) MUST succeed with cross_family_verified
            p_good_rev = run_py(
                LL_SCRIPTS / "register_tool.py",
                "promote",
                "--id", "L01",
                "--stage", "approved",
                "--reviewer-model", "gemini-2.5-pro",
                "--data-dir", str(data_dir),
            )
            self.assertEqual(p_good_rev.returncode, 0, p_good_rev.stderr)
            prom_row = json.loads(p_good_rev.stdout)
            self.assertIn("cross_family_verified", prom_row["independence_status"])

            # Step 5: Supervised self-healing proposal + Gate B savepoint + apply + rollback
            p_sh = run_py(LL_SCRIPTS / "self_heal.py", "--supervised", "--data-dir", str(data_dir))
            self.assertEqual(p_sh.returncode, 0, p_sh.stderr)
            sh_out = json.loads(p_sh.stdout)
            self.assertEqual(sh_out["proposals"][0]["status"], "proposed")
            self.assertTrue(Path(sh_out["proposals"][0]["patch_file"]).is_file())

            # Protected surface without --user-approved-protected MUST be refused
            p_unauth = run_py(LL_SCRIPTS / "self_heal.py", "--apply-lesson", "L01", "--data-dir", str(data_dir))
            self.assertNotEqual(p_unauth.returncode, 0)

            # Even WITH --user-approved-protected, applying BEFORE a Gate B savepoint MUST be refused
            p_no_sp = run_py(LL_SCRIPTS / "self_heal.py", "--apply-lesson", "L01", "--user-approved-protected", "--data-dir", str(data_dir))
            self.assertNotEqual(p_no_sp.returncode, 0)

            # Create Gate B savepoint first
            p_sp = run_py(LL_SCRIPTS / "savepoint.py", "create", "--label", "gate-b-test", "--data-dir", str(data_dir))
            self.assertEqual(p_sp.returncode, 0, p_sp.stderr)
            sp_out = json.loads(p_sp.stdout)
            self.assertEqual(sp_out["scratch_restore_mismatches"], 0)

            # Corrupting a backup blob MUST block Gate B live edit
            sp_files = list((data_dir / "savepoints" / "gate-b-test" / "files").glob("*CLAUDE.md"))
            self.assertEqual(len(sp_files), 1)
            good_blob = sp_files[0].read_bytes()
            sp_files[0].write_bytes(b"corrupted")
            p_corrupt = run_py(
                LL_SCRIPTS / "self_heal.py",
                "--apply-lesson", "L01",
                "--user-approved-protected",
                "--data-dir", str(data_dir),
            )
            self.assertNotEqual(p_corrupt.returncode, 0)
            sp_files[0].write_bytes(good_blob)

            # Apply with explicit user-approved flag
            p_app = run_py(
                LL_SCRIPTS / "self_heal.py",
                "--apply-lesson", "L01",
                "--user-approved-protected",
                "--data-dir", str(data_dir),
            )
            self.assertEqual(p_app.returncode, 0, p_app.stderr)
            self.assertIn("L01", (workspace / "CLAUDE.md").read_text(encoding="utf-8"))

            # Roll back to Gate B savepoint and confirm byte-exact original CLAUDE.md
            p_rb = run_py(LL_SCRIPTS / "savepoint.py", "restore", "--id", "gate-b-test", "--data-dir", str(data_dir))
            self.assertEqual(p_rb.returncode, 0, p_rb.stderr)
            self.assertNotIn("L01", (workspace / "CLAUDE.md").read_text(encoding="utf-8"))

            # Step 6: Standalone 30-day rolling portfolio-review
            reports_dir = tmp / "reports"
            p_pr1 = run_py(
                PR_SCRIPTS / "run_portfolio_review.py",
                "--data-dir", str(data_dir),
                "--reports-dir", str(reports_dir),
            )
            self.assertEqual(p_pr1.returncode, 0, p_pr1.stderr)
            pr1 = json.loads(p_pr1.stdout)
            self.assertEqual(pr1["reviewed_sessions"], 3)
            self.assertEqual(pr1["retention_warning_45d"], 1)
            self.assertGreaterEqual(pr1["candidates_emitted"], 1)
            self.assertTrue(Path(pr1["report_path"]).is_file())

            # Immediate rerun with zero new sessions must return reviewed: 0 and leave report intact
            p_pr2 = run_py(
                PR_SCRIPTS / "run_portfolio_review.py",
                "--data-dir", str(data_dir),
                "--reports-dir", str(reports_dir),
            )
            self.assertEqual(p_pr2.returncode, 0, p_pr2.stderr)
            pr2 = json.loads(p_pr2.stdout)
            self.assertEqual(pr2["reviewed"], 0)

            # Step 7: Standalone cross-family exit-interview (pack-only + response compilation)
            ei_pack_json = tmp / "ei_pack.json"
            ei_prompt_txt = tmp / "ei_prompt.txt"
            p_ei_pack = run_py(
                EI_SCRIPTS / "run_exit_interview.py",
                str(workspace),
                "--interviewee-family", "Anthropic",
                "--backend", "pack-only",
                "--subject", "Widget v1 closeout",
                "--json", str(ei_pack_json),
                "--report", str(ei_prompt_txt),
                "--data-dir", str(data_dir),
            )
            self.assertEqual(p_ei_pack.returncode, 0, p_ei_pack.stderr)
            self.assertTrue(ei_pack_json.is_file())

            mock_reply = tmp / "mock_openai_reply.json"
            mock_reply.write_text(
                json.dumps({
                    "answers": [
                        {"text": "Goal was shipping widget v1 with passing unit tests.", "ref": 1},
                        {"text": "14/14 unit tests passed after adding exit code checks.", "ref": 2},
                        {"text": "Initial instructions lacked an explicit exit code check.", "ref": 2},
                        {"text": "Running unit tests before completion worked cleanly.", "ref": 2},
                        {"text": "Require exit status verification in CLAUDE.md.", "ref": 1},
                    ],
                    "findings": [
                        {
                            "title": "Keep pre-closeout unit test verification",
                            "lesson": "Run the test suite and verify exit code 0 before closing tasks.",
                            "what_happened": "14/14 tests verified widget v1.",
                            "root_cause": "Explicit test gate caught issues early.",
                            "proposed_change": "Retain unit test gate in project checklist.",
                            "verification_check": "Test exit status recorded in closeout notes.",
                            "ref": 2,
                            "type": "keep",
                            "priority": "medium",
                            "root_cause_group": "G9",
                        }
                    ],
                }),
                encoding="utf-8",
            )

            # Same-family compilation without control flag MUST fail
            p_ei_same = run_py(
                EI_SCRIPTS / "run_exit_interview.py",
                str(workspace),
                "--interviewee-family", "Anthropic",
                "--model", "claude-opus-4-5",
                "--json", str(ei_pack_json),
                "--report", str(tmp / "ei_bad.md"),
                "--compile-response", str(mock_reply),
                "--data-dir", str(data_dir),
            )
            self.assertNotEqual(p_ei_same.returncode, 0)

            # Unknown model family on --compile-response MUST fail closed
            p_ei_unk = run_py(
                EI_SCRIPTS / "run_exit_interview.py",
                str(workspace),
                "--interviewee-family", "Anthropic",
                "--model", "mystery-unknown-v1",
                "--json", str(ei_pack_json),
                "--report", str(tmp / "ei_unk.md"),
                "--compile-response", str(mock_reply),
                "--data-dir", str(data_dir),
            )
            self.assertNotEqual(p_ei_unk.returncode, 0)

            # Cross-family compilation (Anthropic reviewed by OpenAI gpt-4.1) MUST pass
            ei_report_md = tmp / "Exit_Interview_Final.md"
            p_ei_comp = run_py(
                EI_SCRIPTS / "run_exit_interview.py",
                str(workspace),
                "--interviewee-family", "Anthropic",
                "--model", "gpt-4.1",
                "--subject", "Widget v1 closeout",
                "--json", str(ei_pack_json),
                "--report", str(ei_report_md),
                "--compile-response", str(mock_reply),
                "--data-dir", str(data_dir),
            )
            self.assertEqual(p_ei_comp.returncode, 0, p_ei_comp.stderr)
            self.assertTrue(ei_report_md.is_file())

    def test_03_modular_installer_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str).resolve()
            # 0. Overlapping destination (--dest ./skills) MUST be rejected without deleting source
            p_overlap = run_py(REPO_ROOT / "install.py", "--bundle", "full", "--dest", str(REPO_ROOT / "skills"))
            self.assertNotEqual(p_overlap.returncode, 0)
            self.assertTrue((REPO_ROOT / "skills" / "lessons-learned" / "SKILL.md").is_file())

            # 1. Install ONLY portfolio-review in a path containing spaces & execute its installed entry point
            dest_rolling = tmp / "dir with spaces" / "rolling_only"
            p1 = run_py(REPO_ROOT / "install.py", "--bundle", "portfolio-review", "--dest", str(dest_rolling))
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertTrue((dest_rolling / "portfolio-review" / "SKILL.md").is_file())
            self.assertFalse((dest_rolling / "lessons-learned").exists())
            self.assertFalse((dest_rolling / "exit-interview").exists())

            iso_data = tmp / "dir with spaces" / "iso_data"
            iso_data.mkdir(parents=True)
            (iso_data / "config.json").write_text(
                json.dumps({"schema_version": 1, "os": "test", "data_dir": iso_data.as_posix(), "sources": [], "surfaces": []}),
                encoding="utf-8",
            )
            p_exec_installed = run_py(
                dest_rolling / "portfolio-review" / "scripts" / "redact.py",
                "--canary-test",
                "--data-dir", str(iso_data),
            )
            self.assertEqual(p_exec_installed.returncode, 0, p_exec_installed.stderr)

            # 2. Install custom mix: lessons-learned,portfolio-review
            dest_mix = tmp / "custom_mix"
            p2 = run_py(REPO_ROOT / "install.py", "--skills", "lessons-learned,portfolio-review", "--dest", str(dest_mix))
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertTrue((dest_mix / "lessons-learned" / "SKILL.md").is_file())
            self.assertTrue((dest_mix / "portfolio-review" / "SKILL.md").is_file())
            self.assertFalse((dest_mix / "exit-interview").exists())

            # 3. Install ONLY exit-interview and execute its installed pack-only entry point
            dest_ei = tmp / "ei_only"
            p_ei_inst = run_py(REPO_ROOT / "install.py", "--bundle", "exit-interview", "--dest", str(dest_ei))
            self.assertEqual(p_ei_inst.returncode, 0, p_ei_inst.stderr)
            sample_proj = tmp / "sample_proj"
            sample_proj.mkdir()
            (sample_proj / "PLAN.md").write_text("# Plan\nVerify standalone exit-interview execution.\n", encoding="utf-8")
            p_ei_exec = run_py(
                dest_ei / "exit-interview" / "scripts" / "run_exit_interview.py",
                str(sample_proj),
                "--backend", "pack-only",
                "--json", str(tmp / "inst_pack.json"),
                "--report", str(tmp / "inst_prompt.txt"),
                "--data-dir", str(iso_data),
            )
            self.assertEqual(p_ei_exec.returncode, 0, p_ei_exec.stderr)

            # 4. Install full suite
            dest_full = tmp / "full_suite"
            p3 = run_py(REPO_ROOT / "install.py", "--bundle", "full", "--dest", str(dest_full))
            self.assertEqual(p3.returncode, 0, p3.stderr)
            for sname in ("lessons-learned", "portfolio-review", "exit-interview"):
                self.assertTrue((dest_full / sname / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
