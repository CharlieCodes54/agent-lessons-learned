"""Gate B immutable savepoint, scratch restore test, and rollback tool.

Zero third-party dependencies.
- Discovers or accepts target instruction files, settings, and skills directories.
- Refuses to snapshot credential files (.env, auth.json, private keys, literal tokens).
- Rejects symlinks/junctions to prevent path traversal.
- Stores byte-exact backups + SHA-256 manifest under <data_dir>/savepoints/<stamp>/.
- Verifies restoration in a disposable scratch folder (mismatches=0) BEFORE any live edits.
- Restores all files (and deletes newly added files recorded at savepoint time) on --restore.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths
import redact

DENY_NAME = re.compile(
    r"token|secret|credential|^\.env|\.env$|^auth(?:\.|$)|^keys\.json|\.(?:pem|key|pfx|p12)$|^oauth",
    re.I,
)
SKIP_NAME = re.compile(
    r"cache|transcript|chat[-_]history|^\.(?:git|trash)$|^sessions$|^node_modules$|^__pycache__$|\.(?:zip|trash|pyc|jsonl|sqlite|sqlite3|db|vscdb)$",
    re.I,
)
SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def is_linked(p: Path) -> bool:
    return paths.is_reparse_or_link(p)


def validate_label(label: str) -> str:
    if (
        not SAFE_LABEL_RE.fullmatch(label)
        or label.endswith(".")
        or ".." in label
        or label.split(".")[0].upper() in WINDOWS_RESERVED
    ):
        raise ValueError(f"Invalid savepoint label '{label}': must be alphanumeric/._- without trailing dot, traversal, or reserved names")
    return label


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def contains_literal_secret(p: Path, data: bytes) -> bool:
    text = data.decode("utf-8", errors="replace")
    if redact.SECRET.search(text) or "BEGIN PRIVATE KEY" in text:
        return True
    if p.suffix.lower() in (".json", ".toml", ".yaml", ".yml"):
        if redact.ASSIGN.search(text):
            return True
    return False


def collect_surface_files(cfg: dict[str, Any], extra_targets: list[Path] | None = None) -> tuple[list[Path], list[str]]:
    found: set[Path] = set()
    skipped_secrets: list[str] = []

    def visit_dir(d: Path) -> None:
        if not d.is_dir() or is_linked(d):
            return
        for entry in sorted(d.iterdir()):
            if is_linked(entry):
                continue
            if DENY_NAME.search(entry.name):
                skipped_secrets.append(entry.as_posix())
                continue
            if SKIP_NAME.search(entry.name):
                continue
            if entry.is_dir():
                visit_dir(entry)
            elif entry.is_file():
                found.add(entry.resolve())

    for surf in cfg.get("surfaces", []):
        sroot = Path(surf["root"])
        if not sroot.is_dir() or is_linked(sroot):
            continue
        for rel_f in surf.get("files", []):
            fp = sroot / rel_f
            if fp.is_file() and not is_linked(fp):
                if DENY_NAME.search(fp.name):
                    skipped_secrets.append(fp.as_posix())
                else:
                    found.add(fp.resolve())
        for rel_d in surf.get("dirs", []):
            visit_dir(sroot / rel_d)

    for ext in extra_targets or []:
        ep = ext.expanduser()
        if ep.exists() and not is_linked(ep):
            if ep.is_file():
                found.add(ep.resolve())
            elif ep.is_dir():
                visit_dir(ep.resolve())

    # Also include lessons_register.json if present
    reg = Path(cfg["data_dir"]) / "index" / "lessons_register.json"
    if reg.is_file():
        found.add(reg.resolve())

    return sorted(found), sorted(set(skipped_secrets))


def create_savepoint(
    data_dir: Path,
    cfg: dict[str, Any],
    label: str | None = None,
    extra_targets: list[Path] | None = None,
    planned_new_files: list[Path] | None = None,
) -> dict[str, Any]:
    stamp = validate_label(label or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ"))
    sp_base = (data_dir / "savepoints").resolve()
    sp_root = (sp_base / stamp).resolve()
    if not sp_root.is_relative_to(sp_base):
        raise ValueError(f"Savepoint path escaped base directory: {sp_root}")
    if sp_root.exists():
        raise FileExistsError(f"Savepoint already exists (write-once): {sp_root}")
    files_dir = sp_root / "files"
    files_dir.mkdir(parents=True, exist_ok=False)

    targets, skipped = collect_surface_files(cfg, extra_targets)
    entries: list[dict[str, Any]] = []

    for idx, fpath in enumerate(targets):
        data = fpath.read_bytes()
        if contains_literal_secret(fpath, data):
            skipped.append(fpath.as_posix())
            continue
        digest = sha256_bytes(data)
        blob_name = f"{idx:05d}_{digest[:12]}_{fpath.name}"
        blob_path = files_dir / blob_name
        blob_path.write_bytes(data)
        entries.append({
            "original_path": fpath.as_posix(),
            "blob_name": blob_name,
            "bytes": len(data),
            "sha256": digest,
        })

    absent_paths = []
    for np in planned_new_files or []:
        rp = np.expanduser().resolve()
        if not rp.exists():
            absent_paths.append(rp.as_posix())

    manifest = {
        "savepoint_id": stamp,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "os": paths.get_os_kind(),
        "file_count": len(entries),
        "total_bytes": sum(e["bytes"] for e in entries),
        "skipped_sensitive_count": len(set(skipped)),
        "absent_before_rollout": sorted(set(absent_paths)),
        "entries": entries,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_sha = sha256_bytes(manifest_bytes)
    (sp_root / "savepoint_manifest.json").write_bytes(manifest_bytes)
    (sp_root / "savepoint_manifest.sha256").write_bytes((manifest_sha + "\n").encode("utf-8"))

    test_res = scratch_restore_test(sp_root)
    if not test_res["passed"]:
        raise RuntimeError(f"Savepoint scratch restore failed: {test_res}")
    return {
        "savepoint_id": stamp,
        "savepoint_dir": sp_root.as_posix(),
        "files_backed_up": len(entries),
        "total_bytes": manifest["total_bytes"],
        "scratch_restore_mismatches": test_res["mismatches"],
        "passed": True,
    }


def load_verified_manifest(sp_root: Path) -> dict[str, Any]:
    m_path = sp_root / "savepoint_manifest.json"
    s_path = sp_root / "savepoint_manifest.sha256"
    raw = m_path.read_bytes()
    expected = s_path.read_text(encoding="utf-8").strip()
    if sha256_bytes(raw) != expected:
        raise RuntimeError(f"Savepoint manifest tamper/corruption detected in {sp_root}")
    return json.loads(raw.decode("utf-8"))


def scratch_restore_test(sp_root: Path) -> dict[str, Any]:
    manifest = load_verified_manifest(sp_root)
    mismatches = 0
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for idx, item in enumerate(manifest["entries"]):
            src_blob = sp_root / "files" / item["blob_name"]
            dst = stage / f"{idx:05d}" / Path(item["original_path"]).name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_blob, dst)
            if sha256_bytes(dst.read_bytes()) != item["sha256"]:
                mismatches += 1

    result = {
        "tested_utc": datetime.now(timezone.utc).isoformat(),
        "files_tested": len(manifest["entries"]),
        "mismatches": mismatches,
        "passed": mismatches == 0,
    }
    (sp_root / "restore_test_result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def restore_live(sp_root: Path, dry_run: bool = False) -> dict[str, Any]:
    manifest = load_verified_manifest(sp_root)
    restored = 0
    removed_new = 0

    for item in manifest["entries"]:
        src_blob = sp_root / "files" / item["blob_name"]
        blob_bytes = src_blob.read_bytes()
        if sha256_bytes(blob_bytes) != item["sha256"]:
            raise RuntimeError(f"Corrupt backup blob: {src_blob}")
        target = Path(item["original_path"])
        if is_linked(target):
            raise RuntimeError(f"Refusing to restore over symlink/junction: {target}")
        if target.is_file() and sha256_bytes(target.read_bytes()) == item["sha256"]:
            continue
        restored += 1
        if not dry_run:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f"{target.name}.restore-tmp")
            tmp.write_bytes(blob_bytes)
            tmp.replace(target)

    for absent_str in manifest.get("absent_before_rollout", []):
        ap = Path(absent_str)
        if ap.is_file() and not is_linked(ap):
            removed_new += 1
            if not dry_run:
                ap.unlink()

    return {
        "savepoint_id": manifest["savepoint_id"],
        "dry_run": dry_run,
        "files_restored": restored,
        "new_files_removed": removed_new,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create a verified Gate B savepoint and run scratch restore check")
    p_create.add_argument("--label", default=None)
    p_create.add_argument("--target", type=Path, action="append", default=[])
    p_create.add_argument("--planned-new", type=Path, action="append", default=[])
    p_create.add_argument("--data-dir", type=Path, default=None)

    p_list = sub.add_parser("list", help="List available savepoints")
    p_list.add_argument("--data-dir", type=Path, default=None)

    p_rest = sub.add_parser("restore", help="Roll back live files to a named savepoint")
    p_rest.add_argument("--id", required=True, help="Savepoint ID folder name")
    p_rest.add_argument("--dry-run", action="store_true")
    p_rest.add_argument("--data-dir", type=Path, default=None)

    args = ap.parse_args()
    data_dir, cfg = paths.load_or_init_config(data_dir=args.data_dir)

    if args.cmd == "create":
        res = create_savepoint(
            data_dir,
            cfg,
            label=args.label,
            extra_targets=args.target,
            planned_new_files=args.planned_new,
        )
        print(json.dumps(res, indent=2))
    elif args.cmd == "list":
        sp_dir = data_dir / "savepoints"
        items = []
        if sp_dir.is_dir():
            for d in sorted(sp_dir.iterdir()):
                if (d / "savepoint_manifest.json").is_file():
                    m = json.loads((d / "savepoint_manifest.json").read_text(encoding="utf-8"))
                    items.append({
                        "savepoint_id": m["savepoint_id"],
                        "created_utc": m["created_utc"],
                        "file_count": m["file_count"],
                        "total_bytes": m["total_bytes"],
                    })
        print(json.dumps(items, indent=2))
    elif args.cmd == "restore":
        validate_label(args.id)
        sp_base = (data_dir / "savepoints").resolve()
        sp_root = (sp_base / args.id).resolve()
        if not sp_root.is_relative_to(sp_base):
            raise ValueError("Invalid savepoint ID")
        print(json.dumps(restore_live(sp_root, dry_run=args.dry_run), indent=2))


if __name__ == "__main__":
    main()
