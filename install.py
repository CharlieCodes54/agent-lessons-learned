#!/usr/bin/env python3
"""Cross-platform modular installer & .skill packager for agent-lessons-learned.

Works on macOS, Windows, and Linux with Python 3.10+ (zero external dependencies).

Lets users pick ANY bundle combination:
  --bundle full              -> lessons-learned + portfolio-review + exit-interview (default)
  --bundle lessons-learned   -> Core systemic history overhaul & self-healing skill ONLY
  --bundle portfolio-review  -> 30-day rolling portfolio review & retention guard ONLY
  --bundle exit-interview    -> Cross-family closeout audit skill ONLY
  --skills a,b               -> Custom comma-separated mix (e.g. lessons-learned,portfolio-review)

And install to ANY agent target:
  --agent claude             -> ~/.claude/skills (or $CLAUDE_CONFIG_DIR/skills)
  --agent codex              -> ~/.agents/skills (Codex / Universal Agent Skills standard)
  --agent gemini             -> ~/.gemini/skills
  --agent cursor             -> ~/.cursor/skills
  --agent hermes             -> ~/.hermes/skills (or %LOCALAPPDATA%/hermes/skills)
  --agent all-detected       -> Installs into every detected agent skills folder on this machine
  --dest /path/to/project/.claude/skills -> Explicit custom destination directory

Also builds distributable `.skill` packages (and `full-suite-bundle.zip`) via `--build-packages`.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
SKILLS_SRC = REPO_ROOT / "skills"
AVAILABLE_SKILLS = ("lessons-learned", "portfolio-review", "exit-interview")

BUNDLES = {
    "full": list(AVAILABLE_SKILLS),
    "lessons-learned": ["lessons-learned"],
    "portfolio-review": ["portfolio-review"],
    "exit-interview": ["exit-interview"],
    "core+rolling": ["lessons-learned", "portfolio-review"],
    "rolling+closeout": ["portfolio-review", "exit-interview"],
}

EXCLUDE_DIRS = {"__pycache__", "node_modules", ".git"}
EXCLUDE_EXTS = {".pyc", ".pyo"}
EXCLUDE_NAMES = {".DS_Store", "Thumbs.db"}


def os_kind() -> str:
    s = platform.system().lower()
    return "macos" if s == "darwin" else ("windows" if s == "windows" else "linux")


def resolve_agent_targets(agent: str) -> list[tuple[str, Path]]:
    home = Path.home()
    kind = os_kind()

    claude_base = Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser() if os.environ.get("CLAUDE_CONFIG_DIR") else (home / ".claude")
    codex_base = home / ".agents"
    gemini_base = home / ".gemini"
    cursor_base = home / ".cursor"

    if os.environ.get("HERMES_HOME"):
        hermes_base = Path(os.environ["HERMES_HOME"]).expanduser()
    elif kind == "windows" and os.environ.get("LOCALAPPDATA") and (Path(os.environ["LOCALAPPDATA"]) / "hermes").is_dir():
        hermes_base = Path(os.environ["LOCALAPPDATA"]) / "hermes"
    else:
        hermes_base = home / ".hermes"

    mapping = {
        "claude": claude_base / "skills",
        "codex": codex_base / "skills",
        "gemini": gemini_base / "skills",
        "cursor": cursor_base / "skills",
        "hermes": hermes_base / "skills",
    }

    if agent in mapping:
        return [(agent, mapping[agent])]

    if agent == "all-detected":
        detected: list[tuple[str, Path]] = []
        if claude_base.is_dir():
            detected.append(("claude", mapping["claude"]))
        if (home / ".codex").is_dir() or codex_base.is_dir():
            detected.append(("codex", mapping["codex"]))
        if gemini_base.is_dir():
            detected.append(("gemini", mapping["gemini"]))
        if cursor_base.is_dir():
            detected.append(("cursor", mapping["cursor"]))
        if hermes_base.is_dir():
            detected.append(("hermes", mapping["hermes"]))
        if not detected:
            detected.append(("claude", mapping["claude"]))
        return detected

    raise ValueError(f"Unknown --agent '{agent}'")


def should_skip(path: Path) -> bool:
    return (
        any(p in EXCLUDE_DIRS for p in path.parts)
        or path.suffix.lower() in EXCLUDE_EXTS
        or path.name in EXCLUDE_NAMES
    )


def copy_skill(skill_name: str, dest_skills_dir: Path, dry_run: bool = False) -> Path:
    src = (SKILLS_SRC / skill_name).resolve()
    if not (src / "SKILL.md").is_file():
        raise FileNotFoundError(f"Missing skill source: {src / 'SKILL.md'}")
    dst = (dest_skills_dir / skill_name).resolve()
    if src == dst or src.is_relative_to(dst) or dst.is_relative_to(src):
        raise ValueError(f"Refusing overlapping source and destination skill paths: src={src}, dst={dst}")
    if dry_run:
        return dst
    dest_skills_dir.mkdir(parents=True, exist_ok=True)
    stage = dest_skills_dir / f".{skill_name}.{os.getpid()}.install-tmp"
    if stage.exists():
        shutil.rmtree(stage)
    try:
        stage.mkdir(parents=True, exist_ok=True)
        for item in sorted(src.rglob("*")):
            rel = item.relative_to(src)
            if should_skip(rel):
                continue
            target = stage / rel
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            elif item.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)
        if dst.exists():
            shutil.rmtree(dst)
        stage.replace(dst)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return dst


def build_dist_packages(dist_dir: Path) -> dict[str, str]:
    dist_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, str] = {}

    # 1. Individual .skill packages (standard Claude / Agent Skill zip format)
    for sname in AVAILABLE_SKILLS:
        sroot = SKILLS_SRC / sname
        pkg_file = dist_dir / f"{sname}.skill"
        with zipfile.ZipFile(pkg_file, "w", zipfile.ZIP_DEFLATED) as zf:
            for fp in sorted(sroot.rglob("*")):
                if not fp.is_file():
                    continue
                arcname = fp.relative_to(SKILLS_SRC)
                if should_skip(arcname):
                    continue
                zf.write(fp, arcname.as_posix())
        outputs[sname] = pkg_file.as_posix()

    # 2. Combo ZIP bundles so users can download any pre-bundled combination straight from GitHub
    combo_defs = {
        "full-suite-bundle.zip": list(AVAILABLE_SKILLS),
        "core-plus-30day-rolling-bundle.zip": ["lessons-learned", "portfolio-review"],
        "lessons-learned-only.zip": ["lessons-learned"],
        "portfolio-review-30day-only.zip": ["portfolio-review"],
        "exit-interview-only.zip": ["exit-interview"],
    }
    for zname, skill_list in combo_defs.items():
        zpath = dist_dir / zname
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            for sname in skill_list:
                sroot = SKILLS_SRC / sname
                for fp in sorted(sroot.rglob("*")):
                    if not fp.is_file():
                        continue
                    rel = fp.relative_to(SKILLS_SRC)
                    if should_skip(rel):
                        continue
                    zf.write(fp, rel.as_posix())
        outputs[zname] = zpath.as_posix()

    return outputs


def parse_selected_skills(bundle: str, custom_skills: str | None) -> list[str]:
    if custom_skills:
        items = [s.strip() for s in custom_skills.split(",") if s.strip()]
        unknown = [s for s in items if s not in AVAILABLE_SKILLS]
        if unknown:
            raise ValueError(f"Unknown skill(s): {unknown}. Valid choices: {AVAILABLE_SKILLS}")
        return list(dict.fromkeys(items))
    return BUNDLES[bundle]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--bundle",
        choices=list(BUNDLES.keys()),
        default="full",
        help="Preset bundle to install: full (all 3), lessons-learned, portfolio-review, exit-interview, core+rolling, or rolling+closeout",
    )
    ap.add_argument(
        "--skills",
        default=None,
        help="Comma-separated custom list of skills (overrides --bundle), e.g. lessons-learned,portfolio-review",
    )
    ap.add_argument(
        "--agent",
        choices=["all-detected", "claude", "codex", "gemini", "cursor", "hermes"],
        default="all-detected",
        help="Which agent skill directory to install into (default: all-detected)",
    )
    ap.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="Explicit destination skills directory (e.g. ./my-repo/.claude/skills). Overrides --agent.",
    )
    ap.add_argument("--uninstall", action="store_true", help="Remove the selected skills from the target directory")
    ap.add_argument("--build-packages", action="store_true", help="Build standalone .skill files and modular .zip bundles into ./dist")
    ap.add_argument("--dry-run", action="store_true", help="Show what would be installed without writing files")
    args = ap.parse_args()

    if args.build_packages:
        built = build_dist_packages(REPO_ROOT / "dist")
        print(json.dumps({"status": "packaged", "artifacts": built}, indent=2))
        return

    selected = parse_selected_skills(args.bundle, args.skills)
    targets = [("custom", args.dest.expanduser().resolve())] if args.dest else resolve_agent_targets(args.agent)

    actions = []
    for label, dest_dir in targets:
        for sname in selected:
            if args.uninstall:
                target_path = dest_dir / sname
                if target_path.is_dir() and not args.dry_run:
                    shutil.rmtree(target_path)
                actions.append({"agent": label, "skill": sname, "action": "uninstalled", "path": target_path.as_posix()})
            else:
                installed_path = copy_skill(sname, dest_dir, dry_run=args.dry_run)
                actions.append({"agent": label, "skill": sname, "action": "installed", "path": installed_path.as_posix()})

    print(json.dumps({
        "dry_run": args.dry_run,
        "os": os_kind(),
        "selected_skills": selected,
        "results": actions,
    }, indent=2))


if __name__ == "__main__":
    main()
