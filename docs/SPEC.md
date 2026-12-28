# DiskGenius `.pmf` (`VIMG`) Format Specification

> Community reverse-engineered specification for DiskGenius NTFS partition backup images (`.pmf`), verified on DiskGenius v5.x–v6.x images. This document is provided for interoperability and data recovery purposes.

## 1. High-Level Layout

| Offset | Length | Description |
|---|---|---|
| `0x0000` | `0x0800` | **`VIMG` Header**: magic, format version, filesystem tag (`NTFS`), source disk model/serial, GPT partition name, volume label, backup timestamp |
| `0x8600` | variable | **Exclusion List**: null-terminated ASCII paths excluded during backup (e.g. `\pagefile.sys`, `Temp`, `System Volume Information`) |
| `~0x8942` | `0x400+` | **Boot Sector Copies**: original MBR (`55 aa`) and partition boot sector copies |
| `table_off - 4` | `4 B` | **`uint32 entry_count`**: number of entries in the global index table (commonly located at `0x107a1`, though may shift if exclusion metadata varies) |
| `table_off` | `entry_count * 68` | **Global Index Table**: fixed 68-byte records mapping each MFT record to its byte offset inside the `.pmf` file |
| `data_start` | to EOF | **Record & Data Stream Area**: FastLZ-compressed metadata blocks immediately followed by chunked FastLZ-compressed file/directory data streams |

## 2. `VIMG` Header Fields (`0x0000..0x0800`)

| Offset | Type | Meaning |
|---|---|---|
| `0x0000` | `char[4]` | Magic `"VIMG"` (`56 49 4d 47`) |
| `0x0004` | `uint32` | Format version (observed `0x13`) |
| `0x000C` | `char[4]` | Filesystem signature (e.g. `"NTFS"`) |
| `0x0017` | `char[]` | Null-terminated ASCII source disk model |
| `0x0041` | `char[]` | Null-terminated ASCII source disk serial |
| `0x00FC` | `utf16le[]` | Partition type/name (e.g. `"Basic data partition"`) |
| `0x0254` | `utf16le[]` | Volume label |
| `0x0274` | `u16, u8[5]` | Backup timestamp: `year (u16 LE)`, `month`, `day`, `hour`, `minute`, `second` |

## 3. Global Index Entry (`68` bytes per entry)

Each entry at `table_off + i * 68`:

| Rel. Offset | Type | Meaning |
|---|---|---|
| `+0x0C` | `uint64` | Windows FILETIME (creation / change) |
| `+0x14` | `uint64` | Windows FILETIME (last modification) |
| `+0x1C` | `uint64` | Logical file size in bytes (`fsize`) |
| `+0x24` | `uint64` | Byte offset (`pmf_off`) of this record in the `.pmf` file (`0` = empty/unallocated slot) |
| `+0x30` | `uint64` | Windows FILETIME |
| `+0x38` | `uint32` | NTFS MFT record number (`mft_id`; root directory is `5`) |

## 4. Record Metadata Block (at `pmf_off`)

### 4.1 21-Byte Record Header (`<QBIII`)
- `mft_id` (`uint64`): NTFS MFT record ID
- `flags` (`uint8`): `0` = FastLZ compressed, non-zero = uncompressed
- `ulen1` (`uint32`): uncompressed metadata length
- `ulen2` (`uint32`): duplicate uncompressed metadata length
- `clen` (`uint32`): compressed payload length immediately following the 21-byte header

### 4.2 Decompressed Metadata Payload (`ulen1` bytes)
- `0x000..0x1FF`: Null-terminated UTF-16LE filename
- `0x208..0x20F`: `uint64` parent MFT reference (lower 48 bits = `parent_mft_id`)
- `0x230..0x233`: `uint32` Windows/NTFS file attributes (`0x10000000` = directory; `0x00401000` = OneDrive cloud-only placeholder `RECALL_ON_DATA_ACCESS | OFFLINE`)
- `0x238..0x23F`: `uint64` self MFT reference
- `0x240..0x63F`: Full 1024-byte NTFS `FILE0` MFT record (with standard USA fixup array, `$FILE_NAME`, resident `$DATA` for small files, and `$INDEX_ROOT` for directories)

## 5. Non-Resident Data Stream (at `pmf_off + 21 + clen`)

For files whose `$DATA` is non-resident (or directories with `$INDEX_ALLOCATION`), compressed chunks follow immediately until `fsize` bytes are produced:

```
struct Chunk {
    uint32_t ulen;      // uncompressed chunk size
    uint32_t clen;      // stored payload size
    uint8_t  data[clen];// raw bytes if clen == ulen, otherwise FastLZ stream
};
```

## 6. Compression Algorithm: FastLZ (Level 1 & Level 2)

DiskGenius uses standard **FastLZ**:
- Level is encoded in the upper 3 bits of the first byte: `level = (data[0] >> 5) + 1`.
- **Level 1 (`level == 1`)**: identical bitstream to `liblzf` (max match offset 8192).
- **Level 2 (`level == 2`)**: automatically used for larger blocks (typically `> 64 KiB`), adding multi-byte length extension (`while code == 255`) and 16-bit extended match distance when `(ctrl & 31) == 31` and `code == 255`.

## 7. EXT4 `VIMG` Variant

DiskGenius `EXT4` `.pmf` images share the `VIMG` header signature at `0x0000` (with `"EXT4"` at `0x0C`, UTF-16LE volume label at `0x74`, and UTF-16LE partition/backup name at `0x254`), but use a simpler **32-byte index table** and **zlib chunk compression**:

- **Index Header (`0x8600`, 16 bytes)**: `<IIII` (`reserved, entry_count, reserved, timestamp`).
- **Index Table (`0x8610`, `entry_count * 32` bytes)**: each entry is `<QQQII`:
  - `inode` (`uint64`): EXT4 inode number (root directory `/` is `2`)
  - `pmf_off` (`uint64`): offset in the `.pmf` file
  - `fsize` (`uint64`): logical file/directory size
  - `reserved` (`uint32`)
  - `mtime` (`uint32`): Unix timestamp
- **Record & Data Stream (at `pmf_off`)**: a sequence of `<II` chunks (`ulen, clen`) followed by `clen` bytes of payload (`zlib` stream when `clen != ulen`, raw bytes when `clen == ulen`).
  - The first chunk decodes to the raw 256-byte EXT4 inode (POSIX mode at `+0x00`, inline fast symlink target at `+0x28` when `size <= 60`).
  - Subsequent chunks hold the raw file bytes or 4096-byte EXT4 directory blocks (`<IHBB` entries).

## 8. `.ptp` Increment Parts (`VITP`)

DiskGenius writes a partition backup as a set: a base `X.pmf` (`VIMG`) plus zero or more increment parts `X-<yyyyMMddHHmmss>.ptp` (`VITP`). All parts share the same 68-byte index entry layout and the same record/chunk encoding as sections 3-5; they differ in where the index lives and how records are addressed.

- **Header (`0x0000`, 0x800 bytes)**: identical field layout to `VIMG` (section 2) with magic `VITP`. The volume label is usually empty on `.ptp` parts, so parts are paired by file-name prefix (`X-<ts>.ptp` <-> `X.pmf`) and then confirmed by source disk serial + partition name.
- **Master index (`0x080D`)**: the newest `.ptp` carries a *full refreshed* 68-byte index table for the whole partition starting at `0x080D` (no count dword; entries are read until an implausible entry or the sparse-run block that follows the table). It supersedes the base `.pmf`'s own index, which only marks the records stored in that file.
- **Record addressing**: a `pmf_off` in any part's index may point into *any* file of the set - the offset ranges overlap - so the reader routes by record-header validation (section 4): the part whose 21-byte header at `pmf_off` matches the entry's `mft_id` owns the record. Entries with `pmf_off == 0` have no stored record.
- **Compression**: on newer backups (`VIMG` version `0x13`, observed 2024) record metadata and data chunks are **zlib** streams (`78 01 ...`) rather than FastLZ; the decoder sniffs the zlib header and falls back to FastLZ otherwise.
- **Orphan increments**: a `.ptp` without its base `.pmf` can only expose records stored inside itself; the master index still lists the whole partition but most entries are unreadable.

## 9. Extraction Completeness: `$INDEX_ALLOCATION` Is Optional

Walking the directory tree (`$INDEX_ROOT` + `$INDEX_ALLOCATION` / `INDX`) is **not** a complete enumeration of the files in a `.pmf`. DiskGenius does not always write an `INDX` block for every directory, especially deep directory trees with many small files. On a real 2024 backup image, tree traversal reached only 345 of 4,768 files under one subtree; the remaining 4,423 files (92%) were present in the image and fully readable, but unreachable through directory entries.

The **68-byte global index table (section 3)** is the authoritative list: every stored file has exactly one entry with a non-zero `pmf_off`, and each entry's MFT record carries its parent reference (section 4.2, `0x208`), so a full path can be reconstructed for any entry without touching directory indexes.

`extract` therefore does both:

1. Walk the directory tree (fast, preserves the on-disk directory structure).
2. Enumerate `iter_all_files()` from the global index and backfill every file under the extracted root that step 1 missed.

The backfill reads one record header per index entry to rebuild paths, which is why extracting a large directory is slower than a pure tree walk. Skipping it trades completeness for speed; there is no flag to disable it because a silently partial restore is worse than a slow one.
