"""Command-line interface for pmf-explorer."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from .parser import PMFReader, format_size
from .server import serve_pmf


def _safe_name(name: str) -> str:
    for ch in ':*?"<>|':
        name = name.replace(ch, "_")
    return name


def _cmd_info(args: argparse.Namespace) -> int:
    with PMFReader(args.image) as pmf:
        non_empty = [e for e in pmf.entries if e[2] != 0]
        logical = sum(e[1] for e in non_empty)
        print(f"Image File     : {args.image}")
        print(f"Image Size     : {format_size(pmf.file_size)}")
        print(f"VIMG Version   : 0x{pmf.info['version']:x}")
        print(f"Filesystem     : {pmf.info['filesystem']}")
        print(f"Volume Label   : {pmf.info['volume_label']}")
        print(f"Partition Name : {pmf.info['partition_name']}")
        print(f"Source Disk    : {pmf.info['disk_model']} (S/N: {pmf.info['disk_serial']})")
        print(f"Backup Time    : {pmf.info['backup_time']}")
        print(f"Index Table    : offset={hex(pmf.table_offset)}, entries={pmf.count:,} ({len(non_empty):,} active)")
        print(f"Logical Size   : {format_size(logical)}")
        chain = getattr(pmf, "chain", None) or []
        if len(chain) > 1:
            print(f"Backup Chain   : {len(chain)} file(s), master index from {os.path.basename(getattr(pmf, 'index_source', chain[-1][0]))}")
            for path, info, _, is_ptp in chain:
                kind = "ptp increment" if is_ptp else "pmf base"
                print(f"  [{kind:>13}] {path}  ({format_size(info.get('_size', 0))})")
        elif getattr(pmf, "is_ptp", False):
            print("Backup Chain   : .ptp without a sibling .pmf base; only records stored in this file are readable")
    return 0


def _cmd_ls(args: argparse.Namespace) -> int:
    with PMFReader(args.image) as pmf:
        mid = pmf.resolve_path(args.path)
        if mid is None:
            print(f"Path not found: {args.path}", file=sys.stderr)
            return 1
        for it in pmf.list_dir(mid):
            if not args.all and not pmf.is_ext4 and it["name"].startswith("$"):
                continue
            kind = "DIR " if it["is_dir"] else "FILE"
            print(f"[{kind}] {it['date']}  {format_size(it['size']):>10}  #{it['id']:<8}  {it['name']}")
    return 0


def _cmd_top(args: argparse.Namespace) -> int:
    with PMFReader(args.image) as pmf:
        for i, r in enumerate(pmf.top_files(args.limit), 1):
            print(f"{i:2d}. {format_size(r['size']):>10}  {r['date']}  #{r['id']:<8}  {r['path']}")
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    with PMFReader(args.image) as pmf:
        if args.id is not None:
            mid = args.id
        else:
            mid = pmf.resolve_path(args.path)
            if mid is None:
                print(f"Path not found: {args.path}", file=sys.stderr)
                return 1

        meta = pmf.read_meta(mid)
        if not meta:
            print(f"MFT record #{mid} not found.", file=sys.stderr)
            return 1

        ok_files = 0
        ok_bytes = 0
        skipped_cloud = 0
        errors = 0
        seen_ids: set = set()

        def extract_file(node_id: int, m: dict, dst_path: str) -> None:
            nonlocal ok_files, ok_bytes, skipped_cloud, errors
            if args.skip_cloud and m["is_cloud_placeholder"]:
                skipped_cloud += 1
                return
            os.makedirs(os.path.dirname(os.path.abspath(dst_path)), exist_ok=True)
            try:
                data = pmf.read_data(node_id)
                if len(data) != m["size"]:
                    print(f"[WARN] Size mismatch #{node_id} {dst_path}: got {len(data)} != {m['size']}", file=sys.stderr)
                    errors += 1
                with open(dst_path, "wb") as f:
                    f.write(data)
                ok_files += 1
                ok_bytes += len(data)
            except Exception as e:
                print(f"[ERR] #{node_id} {dst_path}: {e}", file=sys.stderr)
                errors += 1

        def extract_node(node_id: int, dst_path: str, depth: int = 0) -> None:
            nonlocal ok_files, ok_bytes, skipped_cloud, errors
            m = pmf.read_meta(node_id)
            if not m:
                return
            if m["is_dir"]:
                os.makedirs(dst_path, exist_ok=True)
                if depth >= args.max_depth:
                    return
                for it in pmf.list_dir(node_id):
                    if it["name"] in (".", "..") or (not pmf.is_ext4 and it["name"].startswith("$")):
                        continue
                    extract_node(it["id"], os.path.join(dst_path, _safe_name(it["name"])), depth + 1)
            else:
                seen_ids.add(node_id)
                extract_file(node_id, m, dst_path)

        target_dst = args.output
        if not meta["is_dir"] and os.path.isdir(target_dst):
            target_dst = os.path.join(target_dst, _safe_name(meta["name"]))
        extract_node(mid, target_dst)

        # Directory traversal can miss files when DiskGenius did not store a
        # directory's $INDEX_ALLOCATION blocks. Backfill anything the global index
        # knows about that lives under the extracted root path.
        if meta["is_dir"]:
            root_path = pmf.full_path(mid).rstrip("/") or "/"
            prefix = root_path if root_path.endswith("/") else root_path + "/"
            for fid, fsz, fpath in pmf.iter_all_files():
                if fid in seen_ids:
                    continue
                if not fpath.startswith(prefix):
                    continue
                rel = fpath[len(prefix):]
                dst = os.path.join(target_dst, *[_safe_name(p) for p in rel.split("/") if p])
                fm = pmf.read_meta(fid)
                if fm and not fm["is_dir"]:
                    seen_ids.add(fid)
                    extract_file(fid, fm, dst)

        print(f"Extracted {ok_files} files ({format_size(ok_bytes)}), skipped_cloud={skipped_cloud}, errors={errors}")
    return 0 if errors == 0 else 2


def _cmd_serve(args: argparse.Namespace) -> int:
    serve_pmf(args.image, host=args.host, port=args.port, focus_path=args.path, max_depth=args.max_depth)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pmf-explorer", description="Open-source DiskGenius .pmf/.ptp (VIMG/VITP) NTFS & EXT4 parser, extractor, and web previewer.")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_info = sub.add_parser("info", help="Show VIMG header and index statistics")
    p_info.add_argument("image", help="Path to .pmf file")
    p_info.set_defaults(func=_cmd_info)

    p_ls = sub.add_parser("ls", help="List directory contents inside the image")
    p_ls.add_argument("image", help="Path to .pmf file")
    p_ls.add_argument("path", nargs="?", default="/", help="Directory path inside image (default: /)")
    p_ls.add_argument("-a", "--all", action="store_true", help="Include NTFS system metafiles ($MFT, etc.)")
    p_ls.set_defaults(func=_cmd_ls)

    p_top = sub.add_parser("top", help="List largest files in the image")
    p_top.add_argument("image", help="Path to .pmf file")
    p_top.add_argument("-n", "--limit", type=int, default=30, help="Number of files to show (default: 30)")
    p_top.set_defaults(func=_cmd_top)

    p_ext = sub.add_parser("extract", help="Extract a file or directory from the image")
    p_ext.add_argument("image", help="Path to .pmf file")
    p_ext.add_argument("-p", "--path", default="/", help="File or directory path inside image")
    p_ext.add_argument("--id", type=int, default=None, help="Extract directly by NTFS MFT record ID")
    p_ext.add_argument("-o", "--output", required=True, help="Output file or directory path")
    p_ext.add_argument("--max-depth", type=int, default=16, help="Maximum directory recursion depth")
    p_ext.add_argument("--skip-cloud", action="store_true", default=True, help="Skip OneDrive cloud-only placeholders (default: true)")
    p_ext.set_defaults(func=_cmd_extract)

    p_srv = sub.add_parser("serve", help="Start a mobile-friendly Web UI with live file preview")
    p_srv.add_argument("image", help="Path to .pmf file")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_srv.add_argument("--path", default=None, help="Optional subdirectory to highlight at top")
    p_srv.add_argument("--max-depth", type=int, default=3, help="Tree scan depth (default: 3)")
    p_srv.set_defaults(func=_cmd_serve)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
