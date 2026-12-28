"""Core read-only parser and extractor for DiskGenius .pmf/.ptp (VIMG/VITP) NTFS & EXT4 images."""

from __future__ import annotations

import glob
import re
from collections import deque
import datetime
import os
import stat
import struct
import zlib
from typing import Any, Dict, List, Optional, Set, Tuple

from .fastlz import decompress as fastlz_decompress

CLOUD_PLACEHOLDER_MASK = 0x00401000  # FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE
DEFAULT_COUNT_OFFSET = 0x107A1
DEFAULT_EXT4_HEADER_OFFSET = 0x8600
EXT4_ROOT_INO = 2


def _decompress_block(cdata: bytes, ulen: int) -> bytes:
    """Decompress one PMF/PTP block. Blocks are stored raw when clen == ulen,
    zlib-compressed when the payload starts with a zlib header, otherwise FastLZ."""
    if not cdata:
        return b""
    if ulen and len(cdata) == ulen:
        return cdata
    if cdata[:1] == b"\x78" and len(cdata) >= 2:
        try:
            return zlib.decompress(cdata)
        except zlib.error:
            pass
    return fastlz_decompress(cdata, (ulen or 0) + 1024)


def filetime_to_str(ft: int) -> str:
    if ft < 116444736000000000 or ft > 200000000000000000:
        return "----------"
    try:
        dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return "----------"


def unix_ts_to_str(ts: int) -> str:
    if ts <= 0 or ts > 4102444800:
        return "----------"
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
    except Exception:
        return "----------"


def format_size(num_bytes: int) -> str:
    if num_bytes >= 1024**3:
        return f"{num_bytes / 1024**3:.2f} GB"
    if num_bytes >= 1024**2:
        return f"{num_bytes / 1024**2:.2f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} B"


def _read_cstr(buf: bytes, off: int, max_len: int = 64) -> str:
    chunk = buf[off : off + max_len]
    nul = chunk.find(b"\x00")
    if nul != -1:
        chunk = chunk[:nul]
    return chunk.decode("ascii", errors="replace").strip()


def _read_utf16_z(buf: bytes, off: int = 0, max_bytes: int = 512) -> str:
    end = off
    limit = min(len(buf), off + max_bytes)
    while end + 1 < limit and not (buf[end] == 0 and buf[end + 1] == 0):
        end += 2
    return buf[off:end].decode("utf-16le", errors="replace")


def _parse_index_entries(buf: bytes, start_off: int) -> Dict[int, Tuple[str, int, bool, int]]:
    res: Dict[int, Tuple[str, int, bool, int]] = {}
    pos = start_off
    n = len(buf)
    while pos + 16 <= n:
        file_ref, entry_len, key_len, flags = struct.unpack_from("<QHHH", buf, pos)
        if entry_len < 16 or pos + entry_len > n:
            break
        if flags & 2:
            break
        if key_len >= 0x42 and pos + 16 + 0x42 <= n:
            k = pos + 16
            fsize = struct.unpack_from("<Q", buf, k + 0x30)[0]
            fattr = struct.unpack_from("<I", buf, k + 0x38)[0]
            ln = buf[k + 0x40]
            ns = buf[k + 0x41]
            if k + 0x42 + ln * 2 <= pos + entry_len:
                nm = buf[k + 0x42 : k + 0x42 + ln * 2].decode("utf-16le", errors="replace")
                mid = file_ref & 0xFFFFFFFFFFFF
                is_dir = bool(fattr & 0x10000000)
                if mid not in res or (ns != 2 and res[mid][1] == 2):
                    res[mid] = (nm, ns, is_dir, fsize)
        pos += entry_len
    return res


def _apply_usa_fixup(buf: bytearray, expected_cnt: int) -> None:
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 4)
    if usa_cnt == expected_cnt and usa_off + usa_cnt * 2 <= 64:
        for k in range(expected_cnt - 1):
            end = 512 * (k + 1)
            buf[end - 2 : end] = buf[usa_off + 2 + 2 * k : usa_off + 4 + 2 * k]


def _parse_ext4_dir_entries(buf: bytes) -> List[Tuple[int, int, str]]:
    """Parse raw EXT4 directory block entries into (inode, file_type, name)."""
    pos = 0
    n = len(buf)
    items: List[Tuple[int, int, str]] = []
    while pos + 8 <= n:
        ino, rec_len, name_len, file_type = struct.unpack_from("<IHBB", buf, pos)
        if rec_len < 8 or pos + rec_len > n:
            break
        if ino != 0 and name_len > 0 and pos + 8 + name_len <= n:
            name = buf[pos + 8 : pos + 8 + name_len].decode("utf-8", errors="replace")
            items.append((ino, file_type, name))
        pos += rec_len
    return items


class PMFReader:
    """Read-only parser and file extractor for DiskGenius .pmf (VIMG) NTFS & EXT4 images."""

    def __init__(self, path: str, index_count_offset: Optional[int] = None) -> None:
        self.path = path
        self.f = open(path, "rb")
        self.f.seek(0, os.SEEK_END)
        self.file_size = self.f.tell()
        self.f.seek(0)

        self.header_raw = self.f.read(0x800)
        magic = self.header_raw[:4]
        if magic == b"VITP":
            # .ptp = later part (increment) of a split VIMG backup. It carries a full
            # refreshed index table right after its 0x800 header (no count dword);
            # records may live here or in the base .pmf, routed by record validation.
            self.info = self._parse_vimg_header(self.header_raw)
            self.is_ext4 = self.info["filesystem"].upper().startswith("EXT")
            self.is_ptp = True
            self._open_ptp_chain(index_count_offset)
            return
        if magic != b"VIMG":
            self.f.close()
            raise ValueError(f"Not a DiskGenius VIMG/VITP image (magic={magic!r})")

        self.info = self._parse_vimg_header(self.header_raw)
        self.is_ext4 = self.info["filesystem"].upper().startswith("EXT")
        self.is_ptp = False
        self.by_id: Dict[int, Tuple[int, int, int, int]] = {}
        self.entries: List[Tuple[int, int, int, int]] = []
        self._meta_cache: Dict[int, Dict[str, Any]] = {}
        self._path_cache: Dict[int, str] = {}
        self._ext4_names: Dict[int, str] = {EXT4_ROOT_INO: "/"}
        self._ext4_parents: Dict[int, int] = {EXT4_ROOT_INO: EXT4_ROOT_INO}
        self._ext4_tree_built = False

        if self.is_ext4:
            self.count_offset, self.count = self._locate_ext4_index_table(index_count_offset)
            self.table_offset = self.count_offset + 16
            self.f.seek(self.table_offset)
            self.raw_table = self.f.read(self.count * 32)
            for i in range(self.count):
                off = i * 32
                ino, pmf_off, fsize, _, mtime = struct.unpack_from("<QQQII", self.raw_table, off)
                ent = (ino, fsize, pmf_off, mtime)
                self.entries.append(ent)
                if pmf_off != 0 or ino not in self.by_id:
                    self.by_id[ino] = ent
        else:
            self.count_offset, self.count = self._locate_index_table(index_count_offset)
            self.table_offset = self.count_offset + 4
            self.f.seek(self.table_offset)
            self.raw_table = self.f.read(self.count * 68)
            for i in range(self.count):
                off = i * 68
                fsize, pmf_off = struct.unpack_from("<QQ", self.raw_table, off + 0x1C)
                ft_mod = struct.unpack_from("<Q", self.raw_table, off + 0x14)[0]
                mft_id = struct.unpack_from("<I", self.raw_table, off + 0x38)[0]
                ent = (mft_id, fsize, pmf_off, ft_mod)
                self.entries.append(ent)
                if pmf_off != 0 or mft_id not in self.by_id:
                    self.by_id[mft_id] = ent
            # Auto-attach .ptp increment parts written alongside this .pmf.
            # The newest .ptp carries the refreshed master index for the whole set.
            self._attach_ptp_parts()

    def close(self) -> None:
        for _, _, fh, _ in getattr(self, "chain", []):
            try:
                fh.close()
            except Exception:
                pass
        self.chain = []
        if not self.f.closed:
            self.f.close()

    def __enter__(self) -> "PMFReader":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # ---------------- .ptp (VITP) split-backup support ----------------

    def _open_ptp_chain(self, index_count_offset: Optional[int]) -> None:
        """A .ptp is a later part of a split DiskGenius backup. Build the chain
        [this .ptp, base .pmf] and load the master index from this .ptp (it is
        always the newest part). Records are routed to whichever file validates."""
        self.by_id = {}
        self._meta_cache = {}
        self._path_cache = {}
        self._ext4_names = {EXT4_ROOT_INO: "/"}
        self._ext4_parents = {EXT4_ROOT_INO: EXT4_ROOT_INO}
        self._ext4_tree_built = False
        self.chain = [(self.path, dict(self.info), self.f, True)]
        self.base_path = None
        base = self._find_base_pmf()
        if base:
            fh = open(base, "rb")
            hdr = fh.read(0x800)
            if hdr[:4] == b"VIMG":
                info = self._parse_vimg_header(hdr)
                info["_size"] = os.path.getsize(base)
                self.chain.append((base, info, fh, False))
                self.base_path = base
            else:
                fh.close()
        if self.is_ext4:
            raise ValueError("EXT4 .ptp increments are not supported yet.")
        count, table_raw = self._scan_ptp_table(self.f, self.file_size)
        if count == 0:
            if not self.base_path:
                raise ValueError(
                    "This .ptp is an increment whose base .pmf is missing from its folder, "
                    "and no standalone index table was found in it; nothing can be read on its own."
                )
            raise ValueError("Could not locate 68-byte index table in .ptp (VITP) image.")
        self.count_offset = 0x80D - 4
        self.count = count
        self.table_offset = 0x80D
        self.index_source = self.path
        self.raw_table = table_raw
        self._load_entries_from_table(table_raw, count)

    def _same_backup_partition(self, other_info: Dict[str, Any]) -> bool:
        """Two image files belong to the same backup set when they describe the same
        source disk, the same partition and (when both carry one) the same volume
        label. DiskGenius leaves the label empty on .ptp parts, so an empty label
        on either side is treated as a wildcard."""
        if other_info["disk_serial"] != self.info["disk_serial"]:
            return False
        if other_info["partition_name"] != self.info["partition_name"]:
            return False
        a, b = other_info["volume_label"], self.info["volume_label"]
        return not a or not b or a == b

    def _find_base_pmf(self) -> Optional[str]:
        """Base .pmf pairing: '<X>-<timestamp>.ptp' <-> '<X>.pmf', '<stem>.ptp' <-> '<stem>.pmf',
        else any sibling .pmf whose header matches this .ptp (disk serial + partition
        name + volume label, so two partitions of the same disk don't cross-pair)."""
        d = os.path.dirname(os.path.abspath(self.path))
        stem = os.path.splitext(os.path.basename(self.path))[0]
        stem2 = re.sub(r"-\d{8,14}$", "", stem)
        cands = []
        if stem2 != stem:
            cands.append(os.path.join(d, stem2 + ".pmf"))
        cands.append(os.path.join(d, stem + ".pmf"))
        for c in cands:
            if os.path.isfile(c):
                return c
        # header fallback only among .pmf files sharing the stem prefix, so two
        # partitions of the same source disk (e.g. C-*.ptp and D.pmf) never cross-pair
        for pat in (stem2 + "*.pmf", stem + "*.pmf"):
            for c in sorted(glob.glob(os.path.join(d, pat))):
                try:
                    with open(c, "rb") as fh:
                        h = fh.read(0x800)
                except OSError:
                    continue
                if h[:4] != b"VIMG":
                    continue
                if self._same_backup_partition(self._parse_vimg_header(h)):
                    return c
        return None

    def _attach_ptp_parts(self) -> None:
        """From a .pmf, find sibling .ptp parts of the same backup set and adopt the
        newest .ptp's master index. Sibling rule: '<stem>-<timestamp>.ptp' in the same
        directory whose header matches (disk serial + partition name)."""
        d = os.path.dirname(os.path.abspath(self.path))
        stem = os.path.splitext(os.path.basename(self.path))[0]
        cands = sorted(glob.glob(os.path.join(d, stem + "-*.ptp")))
        parts = []
        for c in cands:
            try:
                with open(c, "rb") as fh:
                    h = fh.read(0x800)
                if h[:4] != b"VITP":
                    continue
                info = self._parse_vimg_header(h)
                if not self._same_backup_partition(info):
                    continue
                info["_size"] = os.path.getsize(c)
                parts.append((c, info))
            except OSError:
                continue
        if not parts:
            self.chain = [(self.path, dict(self.info), self.f, False)]
            return
        # newest by backup_time string (ISO-like, lexicographic) then filename
        parts.sort(key=lambda p: (p[1].get("backup_time", ""), p[0]))
        self.chain = [(self.path, dict(self.info), self.f, False)]
        for c, info in parts:
            fh = open(c, "rb")
            self.chain.append((c, info, fh, True))
        newest_path, newest_info, newest_fh, _ = self.chain[-1]
        count, table_raw = self._scan_ptp_table(newest_fh, newest_info["_size"])
        if count == 0:
            return
        self.index_source = newest_path
        self.count = count
        self.table_offset = 0x80D
        self.count_offset = 0x80D - 4
        self.raw_table = table_raw
        self._load_entries_from_table(table_raw, count)

    def _load_entries_from_table(self, table_raw: bytes, count: int) -> None:
        self.entries = []
        self.by_id = {}
        for i in range(count):
            off = i * 68
            fsize, pmf_off = struct.unpack_from("<QQ", table_raw, off + 0x1C)
            ft_mod = struct.unpack_from("<Q", table_raw, off + 0x14)[0]
            mft_id = struct.unpack_from("<I", table_raw, off + 0x38)[0]
            ent = (mft_id, fsize, pmf_off, ft_mod)
            self.entries.append(ent)
            if pmf_off != 0 or mft_id not in self.by_id:
                self.by_id[mft_id] = ent

    def _scan_ptp_table(self, fh, file_size: int) -> Tuple[int, bytes]:
        """Locate the 68-byte entry table after the 0x800 header. Strategy:
        (1) walk plausible entries from 0x80D until the first implausible one —
        the real table is contiguous-valid, then followed by a sparse-run block
        (00..03 ff xx 00..) that breaks the walk; (2) verify the end lands in a
        gap before the record area."""
        fh.seek(0)
        buf = fh.read(min(file_size, 0x56F000))
        n = len(buf)
        k = 0
        while 0x80D + (k + 1) * 68 <= n:
            s = 0x80D + k * 68
            e = buf[s:s + 68]
            mid = struct.unpack_from("<I", e, 0x38)[0]
            off = struct.unpack_from("<Q", e, 0x24)[0]
            fsize = struct.unpack_from("<Q", e, 0x1C)[0]
            if not (mid < 2**27 and fsize < 2**45 and (off == 0 or off < 2**45)):
                break
            k += 1
        if k:
            return k, buf[0x80D:0x80D + k * 68]
        return 0, b""

    def _route_reader(self, pmf_off: int, mft_id: Optional[int] = None):
        """Return (file_handle, absolute_offset) for a record offset. Parts of a
        backup set have overlapping offset ranges, so route by record-header
        validation (newest part first); if nothing validates, use the first part
        the offset fits in."""
        chain = getattr(self, "chain", None) or [(self.path, self.info, self.f, False)]
        fits = []
        for path, info, fh, _is_ptp in reversed(chain):
            size = info.get("_size", self.file_size)
            if pmf_off + 21 > size:
                continue
            if self._record_header_ok(fh, pmf_off, mft_id, size):
                return fh, pmf_off
            fits.append(fh)
        if fits:
            return fits[0], pmf_off
        return self.f, pmf_off

    def _record_header_ok(self, fh, off: int, mft_id: Optional[int], size: int) -> bool:
        try:
            fh.seek(off)
            rh = fh.read(21)
            if len(rh) < 21:
                return False
            rmft, flg, u1, u2, clen = struct.unpack("<QBIII", rh)
            if rmft >= 10_000_000 or flg not in (0, 1) or u1 != u2 or not (1 <= clen <= u1 + 1024):
                return False
            return off + 21 + clen <= size and (mft_id is None or rmft == mft_id)
        except Exception:
            return False

    def _parse_vimg_header(self, hdr: bytes) -> Dict[str, Any]:
        version = struct.unpack_from("<I", hdr, 4)[0]
        fs_type = _read_cstr(hdr, 0x0C, 8)
        disk_model = _read_cstr(hdr, 0x17, 40)
        disk_serial = _read_cstr(hdr, 0x41, 24)
        if fs_type.upper().startswith("EXT"):
            volume_label = _read_utf16_z(hdr, 0x74, 96)
            part_name = _read_utf16_z(hdr, 0x254, 64)
        else:
            part_name = _read_utf16_z(hdr, 0xFC, 96)
            volume_label = _read_utf16_z(hdr, 0x254, 64)
        yr, mo, dy, hr, mn, sc = struct.unpack_from("<HBBBBB", hdr, 0x274)
        backup_time = (
            f"{yr:04d}-{mo:02d}-{dy:02d} {hr:02d}:{mn:02d}:{sc:02d}"
            if 1990 <= yr <= 2100 and 1 <= mo <= 12 and 1 <= dy <= 31
            else "unknown"
        )
        return {
            "version": version,
            "filesystem": fs_type,
            "disk_model": disk_model,
            "disk_serial": disk_serial,
            "partition_name": part_name,
            "volume_label": volume_label,
            "backup_time": backup_time,
            "image_size": self.file_size,
            "_size": self.file_size,
        }

    def _validate_ext4_table_at(self, hdr_off: int) -> Optional[int]:
        if hdr_off < 0x800 or hdr_off + 16 + 32 > self.file_size:
            return None
        self.f.seek(hdr_off)
        _, cnt, _, _ = struct.unpack("<IIII", self.f.read(16))
        if cnt < 1 or cnt > 50_000_000:
            return None
        table_end = hdr_off + 16 + cnt * 32
        if table_end >= self.file_size:
            return None
        e0 = self.f.read(32)
        ino, pmf_off, _, _, _ = struct.unpack("<QQQII", e0)
        if ino == 0 or pmf_off < table_end or pmf_off + 8 > self.file_size:
            return None
        self.f.seek(pmf_off)
        ulen, clen = struct.unpack("<II", self.f.read(8))
        if 128 <= ulen <= 4096 and 1 <= clen <= ulen + 256 and pmf_off + 8 + clen <= self.file_size:
            return cnt
        return None

    def _locate_ext4_index_table(self, explicit_off: Optional[int]) -> Tuple[int, int]:
        if explicit_off is not None:
            cnt = self._validate_ext4_table_at(explicit_off)
            if cnt is None:
                raise ValueError(f"Invalid EXT4 index table at explicit offset {hex(explicit_off)}")
            return explicit_off, cnt
        cnt = self._validate_ext4_table_at(DEFAULT_EXT4_HEADER_OFFSET)
        if cnt is not None:
            return DEFAULT_EXT4_HEADER_OFFSET, cnt
        raise ValueError("Could not locate 32-byte EXT4 PMF index table in image.")

    def _read_zlib_chunk(self, off: int, fh=None) -> Tuple[bytes, int, int, int]:
        fh = fh or self.f
        fh.seek(off)
        ch = fh.read(8)
        if len(ch) < 8:
            return b"", off, 0, 0
        ulen, clen = struct.unpack("<II", ch)
        if ulen == 0 or clen > 256 * 1024 * 1024:
            return b"", off, 0, 0
        raw = fh.read(clen)
        dec = _decompress_block(raw, ulen)
        return dec, off + 8 + clen, ulen, clen

    def _read_zlib_stream(self, off: int, limit: int, fh=None) -> bytes:
        out = bytearray()
        cur = off
        while len(out) < limit:
            dec, nxt, ulen, _ = self._read_zlib_chunk(cur, fh=fh)
            if ulen == 0 or nxt == cur:
                break
            out.extend(dec[: limit - len(out)])
            cur = nxt
        return bytes(out)

    def _date_str(self, ts: int) -> str:
        return unix_ts_to_str(ts) if self.is_ext4 else filetime_to_str(ts)

    def _validate_table_at(self, count_off: int) -> Optional[int]:
        if count_off < 0x800 or count_off + 4 + 68 > self.file_size:
            return None
        self.f.seek(count_off)
        cnt = struct.unpack("<I", self.f.read(4))[0]
        if cnt < 16 or cnt > 50_000_000:
            return None
        table_end = count_off + 4 + cnt * 68
        if table_end >= self.file_size:
            return None
        # Check first entry's pmf_off points right after table_end
        e0 = self.f.read(68)
        pmf_off = struct.unpack_from("<Q", e0, 0x24)[0]
        mft_id = struct.unpack_from("<I", e0, 0x38)[0]
        if pmf_off < table_end or pmf_off > table_end + 4096:
            return None
        self.f.seek(pmf_off)
        rh = self.f.read(21)
        if len(rh) < 21:
            return None
        rmft, flg, u1, u2, clen = struct.unpack("<QBIII", rh)
        if rmft == mft_id and u1 == u2 and 64 <= u1 <= 65536 and 1 <= clen <= u1 + 1024:
            return cnt
        return None

    def _locate_index_table(self, explicit_off: Optional[int]) -> Tuple[int, int]:
        if explicit_off is not None:
            cnt = self._validate_table_at(explicit_off)
            if cnt is None:
                raise ValueError(f"Invalid index table at explicit offset {hex(explicit_off)}")
            return explicit_off, cnt

        cnt = self._validate_table_at(DEFAULT_COUNT_OFFSET)
        if cnt is not None:
            return DEFAULT_COUNT_OFFSET, cnt

        # Fallback scan for shifted exclusion/header lengths in 0x8000..0x40000
        self.f.seek(0x8000)
        buf = self.f.read(0x38000)
        for rel in range(0, len(buf) - 72):
            cnt_cand = struct.unpack_from("<I", buf, rel)[0]
            if not (16 <= cnt_cand <= 50_000_000):
                continue
            abs_off = 0x8000 + rel
            table_end = abs_off + 4 + cnt_cand * 68
            if table_end >= self.file_size:
                continue
            pmf_off = struct.unpack_from("<Q", buf, rel + 4 + 0x24)[0]
            if table_end <= pmf_off <= table_end + 64:
                if self._validate_table_at(abs_off) is not None:
                    return abs_off, cnt_cand

        raise ValueError("Could not locate 68-byte PMF index table in image.")

    def read_meta(self, mft_id: int, keep_dec: bool = False) -> Optional[Dict[str, Any]]:
        if not keep_dec and mft_id in self._meta_cache:
            return self._meta_cache[mft_id]
        ent = self.by_id.get(mft_id)
        if not ent or ent[2] == 0:
            return None
        _, fsize, pmf_off, ts_mod = ent
        fh, abs_off = self._route_reader(pmf_off, mft_id)
        if self.is_ext4:
            fh.seek(abs_off)
            ch = fh.read(8)
            if len(ch) < 8:
                return None
            ulen, clen = struct.unpack("<II", ch)
            fh.seek(abs_off)
            inode_raw, data_off, ulen2, _ = self._read_zlib_chunk(abs_off, fh=fh)
            if ulen2 == 0 or len(inode_raw) < 128:
                return None
            mode = struct.unpack_from("<H", inode_raw, 0)[0]
            is_dir = stat.S_ISDIR(mode)
            is_link = stat.S_ISLNK(mode)
            name = self._ext4_names.get(mft_id, "/" if mft_id == EXT4_ROOT_INO else f"<ino:{mft_id}>")
            parent_id = self._ext4_parents.get(mft_id)
            res = {
                "id": mft_id,
                "name": name,
                "parent": parent_id,
                "attrs": mode,
                "is_dir": is_dir,
                "is_symlink": is_link,
                "is_cloud_placeholder": False,
                "size": fsize,
                "date": unix_ts_to_str(ts_mod),
                "pmf_off": pmf_off,
                "data_off": data_off,
            }
            self._meta_cache[mft_id] = res
            if keep_dec:
                res = dict(res)
                res["dec"] = inode_raw
            return res

        fh.seek(abs_off)
        rh = fh.read(21)
        if len(rh) < 21:
            return None
        _, flg, ulen1, _, clen = struct.unpack("<QBIII", rh)
        cdata = fh.read(clen)
        dec = _decompress_block(cdata, ulen1) if flg == 0 else cdata
        name = _read_utf16_z(dec, 0, 512)
        parent_id = struct.unpack_from("<Q", dec, 0x208)[0] & 0xFFFFFFFFFFFF if len(dec) >= 0x240 else None
        attrs = struct.unpack_from("<I", dec, 0x230)[0] if len(dec) >= 0x240 else 0
        if attrs == 0 or parent_id in (None, 0):
            # pmf stores its own mini-header before the raw MFT record; derive the
            # fields from the FILE record itself when the shortcut slots are empty
            fp0 = dec.find(b"FILE", 0x200, 0x400)
            if fp0 != -1 and fp0 + 0x30 <= len(dec):
                rec0 = bytearray(dec[fp0:fp0 + 1024])
                _apply_usa_fixup(rec0, 3)
                flags = struct.unpack_from("<H", rec0, 0x16)[0]
                attrs = 0x10000000 if flags & 0x02 else attrs
                p0 = struct.unpack_from("<H", rec0, 0x14)[0]
                while p0 + 16 <= 1024:
                    at0, al0 = struct.unpack_from("<II", rec0, p0)
                    if at0 == 0xFFFFFFFF or al0 < 16 or p0 + al0 > 1024:
                        break
                    if at0 == 0x30 and rec0[p0 + 8] == 0:
                        co0 = struct.unpack_from("<H", rec0, p0 + 0x14)[0]
                        c0 = p0 + co0
                        if c0 + 0x42 <= 1024:
                            pid0 = struct.unpack_from("<Q", rec0, c0)[0] & 0xFFFFFFFFFFFF
                            ns0 = rec0[c0 + 0x41]
                            if ns0 != 2:
                                parent_id = pid0
                                break
                    p0 += al0
        is_dir = bool(attrs & 0x10000000)
        is_cloud = bool(attrs & CLOUD_PLACEHOLDER_MASK)
        res = {
            "id": mft_id,
            "name": name,
            "parent": parent_id,
            "attrs": attrs,
            "is_dir": is_dir,
            "is_cloud_placeholder": is_cloud,
            "size": fsize,
            "date": filetime_to_str(ts_mod),
            "pmf_off": pmf_off,
            "data_off": pmf_off + 21 + clen,
            "src_file": fh,
        }
        self._meta_cache[mft_id] = res
        if keep_dec:
            res = dict(res)
            res["dec"] = dec
        return res

    def _build_ext4_paths(self, target_ids: Optional[Set[int]] = None, max_dirs: int = 50000) -> None:
        if self._ext4_tree_built:
            return
        remaining = set(target_ids) if target_ids is not None else None
        if remaining:
            remaining -= set(self._ext4_parents.keys())
            if not remaining:
                return
        visited: Set[int] = set()
        q: deque[int] = deque([EXT4_ROOT_INO])
        dirs_scanned = 0
        while q and dirs_scanned < max_dirs:
            d_ino = q.popleft()
            if d_ino in visited:
                continue
            visited.add(d_ino)
            dirs_scanned += 1
            for it in self.list_dir(d_ino):
                cid = it["id"]
                nm = it["name"]
                if nm in (".", ".."):
                    continue
                if cid not in self._ext4_names:
                    self._ext4_names[cid] = nm
                if cid not in self._ext4_parents:
                    self._ext4_parents[cid] = d_ino
                if cid in self._meta_cache:
                    self._meta_cache[cid]["name"] = self._ext4_names[cid]
                    self._meta_cache[cid]["parent"] = self._ext4_parents[cid]
                if remaining and cid in remaining:
                    remaining.discard(cid)
                    if not remaining:
                        return
                if it["is_dir"] and cid not in visited:
                    q.append(cid)
        if target_ids is None and not q:
            self._ext4_tree_built = True

    def full_path(self, mft_id: int, depth: int = 0) -> str:
        cached = self._path_cache.get(mft_id)
        if cached is not None:
            return cached
        res = self._full_path_uncached(mft_id, depth)
        self._path_cache[mft_id] = res
        return res

    def _full_path_uncached(self, mft_id: int, depth: int = 0) -> str:
        root_id = EXT4_ROOT_INO if self.is_ext4 else 5
        if mft_id == root_id:
            return "/"
        if depth > 40:
            return f"<id:{mft_id}>"
        if self.is_ext4:
            if mft_id not in self._ext4_parents:
                return f"<ino:{mft_id}>"
            nm = self._ext4_names.get(mft_id, f"<ino:{mft_id}>")
            par = self._ext4_parents.get(mft_id)
            if par is None or par == mft_id:
                return "/" + nm
            p = self.full_path(par, depth + 1)
            return ("" if p == "/" else p) + "/" + nm
        m = self.read_meta(mft_id)
        if not m:
            return f"<id:{mft_id}>"
        if m["parent"] is None or m["parent"] == mft_id:
            return "/" + m["name"]
        p = self.full_path(m["parent"], depth + 1)
        return ("" if p == "/" else p) + "/" + m["name"]

    def iter_all_files(self) -> List[Tuple[int, int, str]]:
        """Yield (mft_id, size, full_path) for every stored file, using the global
        index rather than directory traversal. This is the authoritative file list:
        DiskGenius does not always store a directory's $INDEX_ALLOCATION (INDX)
        blocks, so walking the tree misses files that are still fully present."""
        out = []
        for mid, fsize, pmf_off, _ts in self.entries:
            if pmf_off == 0:
                continue
            m = self.read_meta(mid)
            if not m or m["is_dir"]:
                continue
            out.append((mid, m["size"], self.full_path(mid)))
        return out

    def read_data(self, mft_id: int, max_bytes: Optional[int] = None) -> bytes:
        m = self.read_meta(mft_id, keep_dec=True)
        if not m or m["size"] == 0:
            return b""
        limit = m["size"] if max_bytes is None else min(m["size"], max_bytes)
        if self.is_ext4:
            if m.get("is_symlink") and m["size"] <= 60:
                inode_raw = m.get("dec", b"")
                target = inode_raw[0x28 : 0x28 + m["size"]]
                return target[:limit]
            return self._read_zlib_stream(m["data_off"], limit, fh=m.get("src_file"))

        # Check resident unnamed $DATA (0x80) inside FILE0 first
        dec = m.get("dec", b"")
        fp = dec.find(b"FILE", 0x200, 0x400)
        if fp != -1 and fp + 1024 <= len(dec):
            rec = bytearray(dec[fp : fp + 1024])
            _apply_usa_fixup(rec, 3)
            p = struct.unpack_from("<H", rec, 0x14)[0]
            while p + 16 <= 1024:
                at, al = struct.unpack_from("<II", rec, p)
                if at == 0xFFFFFFFF or al < 16 or p + al > 1024:
                    break
                if at == 0x80 and rec[p + 8] == 0 and rec[p + 9] == 0:
                    vlen = struct.unpack_from("<I", rec, p + 0x10)[0]
                    voff = struct.unpack_from("<H", rec, p + 0x14)[0]
                    res_data = bytes(rec[p + voff : p + voff + vlen])
                    return res_data if max_bytes is None else res_data[:max_bytes]
                p += al

        fh = m.get("src_file") or self.f
        fh.seek(m["data_off"])
        out = bytearray()
        while len(out) < limit:
            ch = fh.read(8)
            if len(ch) < 8:
                break
            ulen, clen = struct.unpack("<II", ch)
            if ulen == 0 or clen > 256 * 1024 * 1024:
                break
            cdata = fh.read(clen)
            out.extend(_decompress_block(cdata, ulen)[: limit - len(out)])
        return bytes(out)

    def list_dir(self, mft_id: int) -> List[Dict[str, Any]]:
        m = self.read_meta(mft_id, keep_dec=True)
        if not m:
            return []
        if self.is_ext4:
            if not m["is_dir"] or m["size"] == 0:
                return []
            raw = self._read_zlib_stream(m["data_off"], min(m["size"], 8 * 1024 * 1024))
            out_ext: List[Dict[str, Any]] = []
            seen: Set[str] = set()
            for off in range(0, len(raw), 4096):
                blk = raw[off : off + 4096]
                for cid, ftype, nm in _parse_ext4_dir_entries(blk):
                    if nm in seen:
                        continue
                    seen.add(nm)
                    ent = self.by_id.get(cid)
                    real_sz = ent[1] if ent else 0
                    real_dt = unix_ts_to_str(ent[3]) if ent else "----------"
                    is_dir = ftype == 2
                    if ftype == 0:
                        cm = self.read_meta(cid)
                        is_dir = bool(cm and cm["is_dir"])
                    if nm not in (".", ".."):
                        self._ext4_names.setdefault(cid, nm)
                        self._ext4_parents.setdefault(cid, mft_id)
                    out_ext.append({"id": cid, "name": nm, "is_dir": is_dir, "size": real_sz, "date": real_dt})
            out_ext.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
            return out_ext

        dec = m["dec"]
        children: Dict[int, Tuple[str, int, bool, int]] = {}

        # 1. Resident $INDEX_ROOT (0x90)
        fp = dec.find(b"FILE", 0x200, 0x400)
        if fp != -1 and fp + 1024 <= len(dec):
            rec = bytearray(dec[fp : fp + 1024])
            _apply_usa_fixup(rec, 3)
            p = struct.unpack_from("<H", rec, 0x14)[0]
            while p + 16 <= 1024:
                at, al = struct.unpack_from("<II", rec, p)
                if at == 0xFFFFFFFF or al < 16 or p + al > 1024:
                    break
                if at == 0x90 and rec[p + 8] == 0:
                    co = struct.unpack_from("<H", rec, p + 0x14)[0]
                    ir = p + co
                    if ir + 32 <= p + al:
                        first_ent = struct.unpack_from("<I", rec, ir + 16)[0]
                        children.update(_parse_index_entries(rec, ir + 16 + first_ent))
                p += al

        # 2. Non-resident $INDEX_ALLOCATION (INDX blocks)
        if m["size"] > 0:
            raw = self.read_data(mft_id, min(m["size"], 8 * 1024 * 1024))
            for off in range(0, len(raw), 4096):
                blk = bytearray(raw[off : off + 4096])
                if len(blk) < 4096 or blk[:4] != b"INDX":
                    continue
                _apply_usa_fixup(blk, 9)
                first_ent = struct.unpack_from("<I", blk, 0x18)[0]
                children.update(_parse_index_entries(blk, 0x18 + first_ent))

        out: List[Dict[str, Any]] = []
        for cid, (nm, _, is_dir, fsz) in children.items():
            ent = self.by_id.get(cid)
            real_sz = ent[1] if ent else fsz
            real_dt = filetime_to_str(ent[3]) if ent else "----------"
            out.append({"id": cid, "name": nm, "is_dir": is_dir, "size": real_sz, "date": real_dt})
        out.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
        return out

    def resolve_path(self, rel_path: str) -> Optional[int]:
        cur = EXT4_ROOT_INO if self.is_ext4 else 5
        parts = [p for p in rel_path.replace("\\", "/").split("/") if p and not p.endswith(":")]
        for part in parts:
            kids = self.list_dir(cur)
            if self.is_ext4:
                hit = [k for k in kids if k["name"] == part]
                if not hit:
                    hit = [k for k in kids if k["name"].lower() == part.lower()]
            else:
                hit = [k for k in kids if k["name"].lower() == part.lower()]
            if not hit:
                return None
            cur = hit[0]["id"]
        return cur

    def top_files(self, limit: int = 30) -> List[Dict[str, Any]]:
        non_empty = [e for e in self.entries if e[2] != 0]
        top_ents = sorted(non_empty, key=lambda x: x[1], reverse=True)[:limit]
        if self.is_ext4:
            self._build_ext4_paths({e[0] for e in top_ents})
        res = []
        for mid, sz, _, ts in top_ents:
            res.append({"id": mid, "size": sz, "date": self._date_str(ts), "path": self.full_path(mid)})
        return res
