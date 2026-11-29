# touch-archive

[![CI & Release](https://github.com/StephenGenusa/touch-archive-datetime/actions/workflows/ci-release.yml/badge.svg)](https://github.com/StephenGenusa/touch-archive-datetime/actions/workflows/ci-release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/StephenGenusa/touch-archive-datetime)](https://github.com/StephenGenusa/touch-archive-datetime/releases/latest)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![Code Style: PEP 8](https://img.shields.io/badge/code%20style-PEP%208-000000.svg)](https://peps.python.org/pep-0008/)
[![Typed: PEP 484](https://img.shields.io/badge/typed-PEP%20484-informational.svg)](https://peps.python.org/pep-0484/)
[![Docstrings: Google / PEP 257](https://img.shields.io/badge/docstrings-Google%20%2F%20PEP%20257-brightgreen.svg)](https://google.github.io/styleguide/pyguide.html#38-comments-and-docstrings)
[![Managed with uv](https://img.shields.io/badge/packaging-uv-purple.svg)](https://docs.astral.sh/uv/)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#installation)

**`touch-archive`** sets the filesystem access and modification timestamps (`atime`/`mtime`) of archives, documents, disk images, and media files to match the newest file inside the archive or the file's embedded metadata date.

Rather than relying solely on filename extensions, `touch-archive` inspects **file headers (magic bytes)** first—automatically handling ZIP-based containers like Crestron `.puf`/`.lpz` packages, Office documents, JAR/APK bundles, and even renamed or extensionless files.

---

## Key Features

- **Header-First Format Detection:** Identifies ZIP, TAR, GZIP, BZIP2, XZ, Zstandard, 7-Zip, RAR (v4 & v5), PDF, ISO 9660, OpenIOC XML, and EXIF-capable image formats directly from magic bytes.
- **Broad Format Coverage:** Handles Crestron/AV archives (`.puf`, `.lpz`, `.cpz`, `.vtz`, `.clz`, `.ch5z`, `.spz`), Office/OpenDocument files (`.docx`, `.xlsx`, `.pptx`, `.odt`, ...), packages (`.whl`, `.jar`, `.apk`, `.epub`, `.gem`), compressed tarballs (`.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`), standalone `.gz` headers, `.7z`, `.rar`, `.pdf` (Info + XMP), `.iso`, `.ioc`, EXIF images, and dozens of additional binary/media formats via `hachoir`.
- **Safe by Default:** Preview changes with `--dry-run`, opt into file logging with `-l` / `--logging` (disabled by default), skip password-protected archives cleanly, and require explicit opt-in (`--delete-empty` / `--delete-invalid`) before removing any files.
- **Trash Integration:** Uses `send2trash` when removing invalid archives unless `--no-trash` is specified.
- **GitHub Branch Archive Datestamping:** Optionally appends `_YYYY_MM_DD` to GitHub branch download archives (`-main.zip`, `-master.zip`, `-develop.zip`, `-devel.zip`, `-gh-pages.zip`).

---

## Supported File Formats

| Format | Detection Method (Header / Magic Bytes) | Common Extensions | Timestamp Source |
| :--- | :--- | :--- | :--- |
| **ZIP containers** | `PK\x03\x04`, `PK\x05\x06`, `PK\x07\x08` | `.zip`, `.puf`, `.lpz`, `.cpz`, `.vtz`, `.clz`, `.ch5z`, `.spz`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.whl`, `.egg`, `.jar`, `.apk`, `.epub`, `.cbz`, `.vsix`, `.nupkg`, `.3mf`, `.kmz` | Newest valid member timestamp |
| **TAR & Ruby Gems** | `ustar` at offset `257` | `.tar`, `.gem` | Newest member `mtime` (falls back to in-memory `metadata.gz` date for `.gem`) |
| **GZIP & Tarballs** | `\x1f\x8b` | `.tar.gz`, `.tgz`, `.gz` | Newest TAR member `mtime`, or embedded 4-byte GZIP header `MTIME` |
| **BZIP2 Tarballs** | `BZh[1-9]` | `.tar.bz2`, `.tbz`, `.tbz2` | Newest TAR member `mtime` |
| **XZ Tarballs** | `\xfd7zXZ\x00` | `.tar.xz`, `.txz` | Newest TAR member `mtime` |
| **Zstandard Tarballs** | `\x28\xb5\x2f\xfd` | `.tar.zst`, `.tzst` | Newest TAR member `mtime` |
| **7-Zip** | `7z\xbc\xaf\x27\x1c` | `.7z` | Newest entry timestamp via `py7zr` |
| **RAR (v4 & v5)** | `Rar!\x1a\x07\x00` / `Rar!\x1a\x07\x01\x00` | `.rar`, `.cbr` | Newest member timestamp via `rarfile` (pure-Python header parsing) |
| **PDF** | `%PDF-` (within first 1024 bytes) | `.pdf` | `/ModDate`, `/CreationDate`, or XMP modify/create dates via `pypdf` |
| **ISO 9660** | `CD001` at offset `0x8001` / `0x8801` / `0x9001` | `.iso` | Newest file timestamp recursively across all ISO directories |
| **EXIF Images** | JPEG, TIFF/RAW, PNG, WebP, HEIF/AVIF headers | `.jpg`, `.jpeg`, `.tif`, `.tiff`, `.cr2`, `.nef`, `.dng`, `.arw`, `.png`, `.webp`, `.heic`, `.avif` | `DateTimeOriginal` / `DateTimeDigitized` / `Image DateTime` via `exifread` (with `hachoir` fallback) |
| **OpenIOC XML** | `<?xml` / `<ioc` + `<authored_date>` | `.ioc` | `<authored_date>` timestamp |
| **Other Media & Binaries** | `hachoir` binary parser fallback | `.mp4`, `.mov`, `.mkv`, `.avi`, `.mp3`, `.wav`, `.flac`, `.exe`, `.dll`, `.msi`, `.doc`, `.xls`, `.cab`, `.rpm`, `.deb`, `.torrent`, ... | `last_modification` or `creation_date` metadata |

---

## Installation

### Prebuilt Binaries

Download standalone executables (no Python installation required) from the [latest GitHub Release](https://github.com/StephenGenusa/touch-archive-datetime/releases/latest):

- **Windows (x64):** `touch-archive-windows-x64.exe`
- **Linux (x64):** `touch-archive-linux-x64`

### Using `uv` (Recommended for Python)

```bash
uv sync
```

### Using `pip`

```bash
pip install .
```

---

## Usage

Run via the installed console script (or directly with Python):

```bash
uv run touch-archive /path/to/archives
# or
python touch_archive.py /path/to/archives
```

### Common Examples

```bash
# Preview changes without modifying any files
uv run touch-archive /path/to/archives --dry-run

# Enable file logging (writes to file_errors.txt by default)
uv run touch-archive /path/to/archives -l

# Write logs to a custom file path
uv run touch-archive /path/to/archives --log-file scan.log

# Scan only the top-level directory without renaming GitHub archives
uv run touch-archive /path/to/archives --no-recursive --no-rename-github

# Detect and interactively move corrupt archives to the trash
uv run touch-archive /path/to/archives --delete-invalid
```

### CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `path` | *(required)* | Target file or directory path to process. |
| `-n`, `--dry-run` | `False` | Preview timestamps, renames, and deletions without modifying files. |
| `-l`, `--logging` | `False` | Enable writing log output to a file (`file_errors.txt` unless `--log-file` is set). |
| `--log-file PATH` | `None` | Write log output to `PATH` (automatically enables file logging). |
| `--no-recursive` | `False` | Only process files in the top-level directory. |
| `--delete-empty` | `False` | Delete 0-byte files that have known archive extensions. |
| `--delete-invalid` | `False` | Prompt to trash or delete files detected as corrupt archives. |
| `--no-trash` | `False` | Permanently delete files instead of using `send2trash` with `--delete-invalid`. |
| `--no-rename-github` | `False` | Disable appending `_YYYY_MM_DD` to GitHub branch ZIP downloads. |
| `--no-hachoir` | `False` | Skip `hachoir` metadata fallback for unrecognized file headers. |
| `-v`, `--verbose` | `False` | Enable `DEBUG`-level output. |
| `-q`, `--quiet` | `False` | Only display warnings and errors. |

---

## Programmatic Usage

```python
from pathlib import Path
from touch_archive import TouchConfig, scan_path

config = TouchConfig(dry_run=True, rename_github_archives=False)
stats = scan_path(Path("/path/to/archives"), config)
print(f"Processed {stats.processed}, would touch {stats.touched}")
```

---

## Development & Testing

Run the test suite with `pytest`:

```bash
uv run pytest
```

---

## Safety Notes

> [!IMPORTANT]
> **Corrupt Archive Detection:** Some Python builds may lack optional native compression libraries (for example, `zlib`, `bz2`, or `lzma`), which can cause valid archives to appear unreadable. Always inspect the reported invalid files (or run with `--dry-run` first) before confirming deletion with `--delete-invalid`.
