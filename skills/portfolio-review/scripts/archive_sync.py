"""Cross-platform discovery and read-only archive sync for agent-lessons-learned.

Zero third-party dependencies.
- Discovers AI chat histories across macOS, Windows, and Linux (or uses config.json).
- Copies new/changed transcripts and online-backs up SQLite databases (read-only / immutable)
  into <data_dir>/raw/<source>/ without ever writing under a source path, deleting archived
  files, overwriting larger histories with truncated ones, or copying credential files.
- Writes <data_dir>/manifest.csv and <data_dir>/manifest_summary.json with SHA-256 digests.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths

EXCLUDE_NAME = re.compile(
    r"(^\.env|\.env$|^\.netrc$|^auth\.json$|^oauth|^id_(rsa|dsa|ecdsa|ed25519)|api[_-]?key"
    r"|(^|[_.-])(credentials?|secrets?|tokens?)\.[a-z0-9]+$|\.(key|pem|pfx|p12)$)",
    re.I,
)
EXCLUDE_DIR = {"secrets", ".git", "node_modules", "__pycache__"}
SQLITE_EXT = (".sqlite", ".sqlite3", ".db", ".vscdb")
SKIP_SIDECAR = ("-wal", "-shm", "-journal")


def excluded(rel: str) -> bool:
    parts = rel.split("/")
    return bool(EXCLUDE_NAME.search(parts[-1])) or any(p.lower() in EXCLUDE_DIR for p in parts[:-1])


def walk(root: Path, pick_regex: str | None = None) -> Iterator[tuple[Path, str]]:
    if paths.is_reparse_or_link(root):
        return
    if root.is_file():
        yield root, root.name
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = [
            dn
            for dn in dirs
            if dn.lower() not in EXCLUDE_DIR and not paths.is_reparse_or_link(Path(d) / dn, stop_at=root)
        ]
        for f in files:
            p = Path(d) / f
            if paths.is_reparse_or_link(p, stop_at=root):
                continue
            rel = p.relative_to(root).as_posix()
            if pick_regex is None or re.search(pick_regex, rel):
                yield p, rel


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def tmpname(dst: Path) -> Path:
    return dst.with_name(f"{dst.name}.{os.getpid()}.sync-tmp")


def is_sqlite(p: Path) -> bool:
    try:
        with p.open("rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def kept_name(dst: Path, mtime_ns: int) -> Path:
    t = datetime.fromtimestamp(mtime_ns / 1e9, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return dst.with_name(f"{dst.stem}.kept-{t}{dst.suffix}")


def safe_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = tmpname(dst)
    st = src.stat()
    h = hashlib.sha256()
    try:
        with src.open("rb") as a, tmp.open("wb") as b:
            for blk in iter(lambda: a.read(1 << 20), b""):
                h.update(blk)
                b.write(blk)
        if sha_file(tmp) != h.hexdigest():
            raise OSError("SHA-256 mismatch after copy")
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        tmp.replace(dst)
    finally:
        tmp.unlink(missing_ok=True)


def sqlite_backup(src: Path, dst: Path, integrity_out: list[str], mt_ns: int) -> str:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = tmpname(dst)
    # Strictly use mode=ro (never immutable=1 on live stores) so SQLite acquires proper read locks or fails closed
    uri = src.resolve().as_uri() + "?mode=ro"
    try:
        s = sqlite3.connect(uri, uri=True, timeout=15.0)
        d = sqlite3.connect(str(tmp))
        try:
            s.backup(d)
            ok = d.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            d.close()
            s.close()
        integrity_out.append(ok)
        if ok != "ok":
            raise RuntimeError(f"SQLite integrity_check failed: {ok}")
        os.utime(tmp, ns=(mt_ns, mt_ns))
        if dst.exists():
            if sha_file(dst) == sha_file(tmp):
                os.utime(dst, ns=(mt_ns, mt_ns))
                return "same"
            if tmp.stat().st_size < dst.stat().st_size:
                kept = kept_name(dst, mt_ns)
                if kept.exists():
                    return "same"
                tmp.replace(kept)
                return "kept"
        tmp.replace(dst)
        return "new"
    finally:
        tmp.unlink(missing_ok=True)


def new_counts() -> dict[str, Any]:
    return {
        "seen": 0,
        "new": 0,
        "changed": 0,
        "unchanged": 0,
        "kept_both": 0,
        "excluded": 0,
        "bytes": 0,
        "errors": 0,
    }


def note_error(c: dict[str, Any], err: Exception | str, path: Path) -> None:
    c["errors"] += 1
    c.setdefault("error_kinds", []).append(type(err).__name__ if isinstance(err, Exception) else str(err))
    c.setdefault("error_paths", []).append(path.as_posix())


def sync_file(
    src: Path,
    dst: Path,
    c: dict[str, Any],
    dry: bool,
    planned: dict[str, tuple[int, int]],
    left_out: list[str],
    rel: str,
) -> None:
    if excluded(rel):
        c["excluded"] += 1
        left_out.append(src.as_posix())
        return
    c["seen"] += 1
    try:
        st = src.stat()
        is_db = src.name.lower().endswith(SQLITE_EXT) and is_sqlite(src)
        if is_db:
            wal = Path(str(src) + "-wal")
            shm = Path(str(src) + "-shm")
            if wal.exists() and not shm.exists():
                note_error(c, "WalWithoutShm", src)
                return
            mt = max(st.st_mtime_ns, wal.stat().st_mtime_ns if wal.exists() else 0)
        else:
            mt = st.st_mtime_ns

        dst_key = dst.as_posix()
        ds = planned.get(dst_key)
        if ds is None and dst.exists():
            d = dst.stat()
            ds = (d.st_size, d.st_mtime_ns)

        kind = "new"
        if ds is None:
            c["new"] += 1
            c["bytes"] += st.st_size
            target = dst
        elif is_db:
            if mt <= ds[1]:
                c["unchanged"] += 1
                return
            kind = "changed"
            c["changed"] += 1
            c["bytes"] += st.st_size
            target = dst
        elif mt <= ds[1]:
            c["unchanged"] += 1
            return
        elif st.st_size < ds[0]:
            target = kept_name(dst, mt)
            if target.exists() or target.as_posix() in planned:
                c["unchanged"] += 1
                return
            c["kept_both"] += 1
            c["bytes"] += st.st_size
        else:
            c["changed"] += 1
            c["bytes"] += st.st_size
            target = dst

        if dry:
            planned[target.as_posix()] = (st.st_size, mt)
        elif is_db:
            res: list[str] = []
            try:
                r = sqlite_backup(src, dst, res, mt)
            finally:
                c.setdefault("integrity", []).extend(res)
            if r != "new" and kind == "changed":
                c["changed"] -= 1
                c["unchanged" if r == "same" else "kept_both"] += 1
        else:
            safe_copy(src, target)
    except Exception as e:
        note_error(c, e, src)


def build_manifest(data_dir: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    raw_root = data_dir / "raw"
    rows: list[dict[str, Any]] = []
    by_source: dict[str, dict[str, int]] = {}
    kind_map = {s["name"]: s["kind"] for s in cfg.get("sources", [])}

    if raw_root.is_dir():
        for src_dir in sorted(p for p in raw_root.iterdir() if p.is_dir()):
            sname = src_dir.name
            files_count = 0
            bytes_count = 0
            for fpath in sorted(p for p in src_dir.rglob("*") if p.is_file() and not p.name.endswith(".sync-tmp")):
                rel = fpath.relative_to(src_dir).as_posix()
                st = fpath.stat()
                digest = sha_file(fpath)
                mtime_utc = datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()
                rows.append({
                    "source": sname,
                    "kind": kind_map.get(sname, sname),
                    "rel_path": rel,
                    "bytes": st.st_size,
                    "sha256": digest,
                    "mtime_utc": mtime_utc,
                })
                files_count += 1
                bytes_count += st.st_size
            by_source[sname] = {"files": files_count, "bytes": bytes_count}

    manifest_csv = data_dir / "manifest.csv"
    tmp_csv = manifest_csv.with_suffix(".tmp")
    with tmp_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["source", "kind", "rel_path", "bytes", "sha256", "mtime_utc"])
        writer.writeheader()
        writer.writerows(rows)
    tmp_csv.replace(manifest_csv)

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "total_files": len(rows),
        "total_bytes": sum(r["bytes"] for r in rows),
        "by_source": by_source,
    }
    summary_path = data_dir / "manifest_summary.json"
    tmp_sum = summary_path.with_suffix(".tmp")
    tmp_sum.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    tmp_sum.replace(summary_path)
    return summary


def verify_raw_manifest(data_dir: Path) -> dict[str, Any]:
    manifest_csv = data_dir / "manifest.csv"
    if not manifest_csv.is_file():
        raise FileNotFoundError(f"Missing manifest: {manifest_csv}")
    raw_root = data_dir / "raw"
    checked = 0
    mismatches: list[str] = []
    missing: list[str] = []
    with manifest_csv.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            checked += 1
            p = raw_root / row["source"] / row["rel_path"]
            if not p.is_file():
                missing.append(f"{row['source']}/{row['rel_path']}")
            elif sha_file(p) != row["sha256"]:
                mismatches.append(f"{row['source']}/{row['rel_path']}")
    return {
        "checked": checked,
        "missing": missing,
        "mismatches": mismatches,
        "passed": not missing and not mismatches,
    }


def run_sync(data_dir: Path, cfg: dict[str, Any], dry: bool = False) -> dict[str, Any]:
    raw = data_dir / "raw"
    planned: dict[str, tuple[int, int]] = {}
    left_out: list[str] = []
    totals: dict[str, dict[str, Any]] = {}
    sources = cfg.get("sources", [])
    names = list(dict.fromkeys(s["name"] for s in sources))

    for name in names:
        c = totals[name] = new_counts()
        dest_root = raw / name
        for s in sources:
            if s["name"] != name:
                continue
            spath = Path(s["path"])
            if not spath.exists():
                note_error(c, "SourceMissing", spath)
                continue
            for p, rel in walk(spath, s.get("pick_regex")):
                if rel.lower().endswith(SKIP_SIDECAR):
                    continue
                rel_full = s["subpath"] if spath.is_file() else f"{s['subpath']}/{rel}"
                sync_file(p, dest_root / rel_full, c, dry, planned, left_out, rel)

    manifest_summary = None if dry else build_manifest(data_dir, cfg)
    return {
        "dry_run": dry,
        "data_dir": data_dir.as_posix(),
        "sources_synced": totals,
        "excluded_paths_count": len(left_out),
        "manifest": manifest_summary,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--discover", action="store_true", help="Discover AI history stores & instruction surfaces on this machine")
    ap.add_argument("--sync", action="store_true", help="Sync discovered history stores into the isolated raw archive")
    ap.add_argument("--dry-run", action="store_true", help="Preview sync counts without copying files")
    ap.add_argument("--verify-manifest", action="store_true", help="Verify SHA-256 integrity of raw archive against manifest.csv")
    ap.add_argument("--data-dir", type=Path, default=None, help="Override private archive directory")
    ap.add_argument("--scan-root", type=Path, action="append", default=[], help="Extra directory or export file to include in discovery")
    ap.add_argument("--project-root", type=Path, action="append", default=[], help="Project workspace root to include in instruction surface discovery")
    ap.add_argument("--refresh-config", action="store_true", help="Re-probe paths and rewrite config.json")
    args = ap.parse_args()

    projects = list(args.project_root) or [Path.cwd()]
    data_dir, cfg = paths.load_or_init_config(
        data_dir=args.data_dir,
        extra_scan_roots=args.scan_root,
        project_roots=projects,
        refresh=args.refresh_config or bool(args.scan_root),
    )

    if args.verify_manifest:
        res = verify_raw_manifest(data_dir)
        print(json.dumps(res, indent=2))
        sys.exit(0 if res["passed"] else 1)

    if args.discover and not args.sync:
        print(json.dumps(cfg, indent=2))
        return

    if args.sync or args.dry_run:
        res = run_sync(data_dir, cfg, dry=args.dry_run)
        print(json.dumps(res, indent=2))
        has_err = any(c["errors"] for c in res["sources_synced"].values())
        sys.exit(1 if has_err else 0)

    ap.print_help()


if __name__ == "__main__":
    main()
