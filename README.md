# pmf-explorer

An open-source, **zero-dependency** Python parser, file browser, lossless extractor, and mobile-friendly web previewer for **DiskGenius `.pmf` (`VIMG`) NTFS / EXT4 partition backup images**, including `.ptp` (`VITP`) increment parts.

> Read-only by design: never modifies your `.pmf` image, requires no DiskGenius installation, and works on Windows, macOS, and Linux.

## Features

- **Zero third-party dependencies** — pure Python 3.9+ standard library.
- **FastLZ Level 1 & Level 2 decompressor** (`pmf_explorer/fastlz.py`) — handles both metadata blocks and large (>64 KiB) compressed file chunks.
- **Instant directory browsing** — reads the 68-byte global index table + NTFS `FILE0` / `$INDEX_ROOT` / `$INDEX_ALLOCATION` (`INDX`) directly without extracting the whole partition.
- **Byte-exact file extraction** — supports both non-resident chunked streams and small NTFS resident `$DATA` files, with automatic detection/skipping of OneDrive cloud-only placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | OFFLINE`).
- **Complete extraction** — `extract` walks the directory tree *and* backfills from the authoritative 68-byte global index, so files are recovered even when DiskGenius did not store a directory's `$INDEX_ALLOCATION` (`INDX`) blocks. Directory traversal alone can silently miss most of a subtree on real-world images.
- **Fast path resolution** — `full_path` results are cached, so listing the largest files or resolving deep paths does not re-walk the parent chain for every entry.
- **Automatic `.ptp` increment support** — opening either `X.pmf` or `X-<timestamp>.ptp` auto-pairs the backup set, adopts the newest part's refreshed master index, and routes every record to the file that actually stores it (header-validated, since part offset ranges overlap). Newer zlib-compressed (`0x13`) backups are detected automatically alongside FastLZ.
- **Mobile-friendly Web UI & live preview** (`serve`) — browse, search, download, and preview images, PDFs, audio/video, text/code, and Office documents (`.docx`, `.pptx`, `.xlsx`) directly from inside a `.pmf` image over LAN or Tailscale.

## Installation

```bash
git clone https://github.com/SsuJojo/pmf-explorer.git
cd pmf-explorer
pip install .
# or, without installing: python -m pmf_explorer --help
```

Prebuilt packages are attached to each [GitHub Release](https://github.com/SsuJojo/pmf-explorer/releases) (`pmf_explorer-<version>-py3-none-any.whl` and `pmf_explorer-<version>.tar.gz`):

```bash
pip install https://github.com/SsuJojo/pmf-explorer/releases/latest/download/pmf_explorer-0.2.0-py3-none-any.whl
```

Or run directly without installing:

```bash
python -m pmf_explorer --help
```

## Usage

### 1. Inspect image metadata
```bash
pmf-explorer info backup.pmf
```

### 2. List directories or find the largest files
```bash
pmf-explorer ls backup.pmf /Users
pmf-explorer top backup.pmf -n 30
```

### 3. Extract a file or directory
```bash
# By path
pmf-explorer extract backup.pmf -p /Users/Alice/Documents -o ./recovered_docs

# Or directly by NTFS MFT record ID
pmf-explorer extract backup.pmf --id 64733 -o ./recovered.docx
```

> Note: extracting a large directory can take a while, because the global-index backfill reads each record's metadata to rebuild its full path. That is the price of completeness — it is what recovered 4,768 files (3.08 GB) from a real image whose directory tree only exposed 345 of them.

### 4. Launch the Web Browser & Live Previewer
```bash
pmf-explorer serve backup.pmf --host 127.0.0.1 --port 8765
# Or bind to your Tailscale / LAN IP to browse from a phone:
pmf-explorer serve backup.pmf --host 100.x.y.z --port 8765 --path /Users/Alice/Documents
```

## Format Specification

See [docs/SPEC.md](docs/SPEC.md) for the reverse-engineered `VIMG` header, 68-byte global index table, 21-byte record header, FastLZ chunking, and NTFS integration details.

Also covered in the spec: EXT4 images, `.ptp` increment parts, and why directory traversal alone is not a complete file list (section 9).

## Limitations

- Currently verified on **NTFS** and **EXT4** `.pmf` partition images created by DiskGenius v5.x–v6.x, including `.ptp` increment parts.
- Encrypted/password-protected `.pmf` files and FAT32 images are not yet supported.
- Orphan `.ptp` increments (base `.pmf` missing) can only expose records stored inside the part itself.
- This project is an independent community effort and is not affiliated with or endorsed by DiskGenius / Eassos.

## License

[MIT](LICENSE)
