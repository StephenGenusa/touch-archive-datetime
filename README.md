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

Rather than relying solely on filename extensions, `touch-archive` inspects **file headers (magic bytes)** first, automatically handling ZIP-based containers like Crestron `.puf`/`.lpz` packages, Office documents, JAR/APK bundles, and even renamed or extensionless files.

Version 3.0 is a rewrite as a class-based package (`touch_archive/`) with about 25 additional formats. The command line is unchanged; the Python API is not (see [Python API](#python-api)).

---

## Key Features

- **Header-First Format Detection:** Identifies archives, compressors, packages, disk images, PDF, OpenIOC XML, and EXIF-capable image formats directly from magic bytes, trailers, or fixed offsets. A few weak signatures (ARC, raw LZMA) also use the file extension.
- **Broad Format Coverage:** ZIP-based containers (Crestron/AV, Office/OpenDocument, `.jar`, `.apk`, `.whl`, `.epub`, ...), tarballs in every common compression, 7-Zip, RAR, Unix and Windows packages (`.deb`, `.rpm`, `.cab`, `.cpio`, `.xar`), legacy DOS/Mac archivers (LZH, ARJ, ACE, ARC, ZOO, StuffIt, ALZ), WARC, ZPAQ, disk images (ISO 9660, UDF, SquashFS, WIM, VHD, DMG), PDF, EXIF images, and dozens of media/binary formats via `hachoir`.
- **Safe by Default:** Preview changes with `--dry-run`, opt into file logging with `-l` / `--logging` (disabled by default), skip password-protected archives cleanly, and require explicit opt-in (`--delete-empty` / `--delete-invalid`) before removing any files.
- **Streaming and Bounded:** Handlers read headers or stream through memory; nothing is extracted to disk, and header allocations, entry counts and pure-Python stream sizes are capped.
- **Trash Integration:** Uses `send2trash` when removing invalid archives unless `--no-trash` is specified.
- **GitHub Branch Archive Datestamping:** Optionally appends `_YYYY_MM_DD` to GitHub branch download archives (`-main.zip`, `-master.zip`, `-develop.zip`, `-devel.zip`, `-gh-pages.zip`).

---

## Supported File Formats

| Format | Detection Method (Header / Magic Bytes) | Common Extensions | Timestamp Source |
| :--- | :--- | :--- | :--- |
| **ZIP containers** | `PK\x03\x04`, `PK\x05\x06`, `PK\x07\x08` | `.zip`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.whl`, `.egg`, `.jar`, `.war`, `.apk`, `.epub`, `.cbz`, `.vsix`, `.nupkg`, `.3mf`, `.kmz`, `.puf`, `.lpz`, `.cpz`, `.vtz`, `.clz`, `.ch5z`, `.spz` | Newest valid member timestamp |
| **Chrome extensions (CRX)** | `Cr24` | `.crx` | Newest member timestamp of the embedded ZIP |
| **JMOD** | `JM\x01\x00` | `.jmod` | Newest member timestamp of the embedded ZIP |
| **ZIP self-extractors** | `MZ` executable with a ZIP end-of-directory record | `.exe` | Newest member timestamp of the appended ZIP (PE metadata via `hachoir` otherwise) |
| **TAR & Ruby Gems** | `ustar` at offset `257` | `.tar`, `.gem`, `.crate`, `.cbt` | Newest member `mtime` (falls back to in-memory `metadata.gz` date for `.gem`) |
| **GZIP & Tarballs** | `\x1f\x8b` | `.tar.gz`, `.tgz`, `.gz`, `.cpio.gz` | Newest TAR/cpio/WARC member time, or embedded 4-byte GZIP header `MTIME` |
| **BZIP2 Tarballs** | `BZh[1-9]` | `.tar.bz2`, `.tbz`, `.tbz2`, `.cpio.bz2` | Newest inner member time |
| **XZ Tarballs** | `\xfd7zXZ\x00` | `.tar.xz`, `.txz`, `.cpio.xz` | Newest inner member time |
| **Zstandard Tarballs** | `\x28\xb5\x2f\xfd` | `.tar.zst`, `.tzst`, `.cpio.zst` | Newest inner member time (needs Python 3.14+ or `backports.zstd`) |
| **LZMA (alone) Tarballs** | LZMA-alone header, **plus** `.tar.lzma` / `.tlz` / `.cpio.lzma` extension | `.tar.lzma`, `.cpio.lzma` | Newest inner member time |
| **lzip Tarballs** | `LZIP\x01` | `.tar.lz`, `.tlz` | Newest inner member time (pure Python) |
| **LZ4 Tarballs** | `\x04\x22\x4d\x18` | `.tar.lz4`, `.tlz4`, `.cpio.lz4` | Newest inner member time (pure Python) |
| **compress (`.Z`) Tarballs** | `\x1f\x9d` | `.tar.Z`, `.taz` | Newest inner member time (pure Python) |
| **7-Zip** | `7z\xbc\xaf\x27\x1c` | `.7z`, `.cb7` | Newest entry timestamp via `py7zr` |
| **RAR (v4 & v5)** | `Rar!\x1a\x07\x00` / `Rar!\x1a\x07\x01\x00` | `.rar`, `.cbr` | Newest member timestamp via `rarfile` (pure-Python header parsing) |
| **CAB** | `MSCF` (InstallShield `ISc(` is recognised and skipped) | `.cab` | Newest file entry date (DOS local time) |
| **ar / Debian packages** | `!<arch>\n` | `.a`, `.ar`, `.deb` | Newest member `mtime`; for `.deb`, the newest inner `data.tar*`/`control.tar*` member |
| **RPM** | `\xed\xab\xee\xdb` | `.rpm` | Newest valid file mtime, else the package build time |
| **cpio** | `070701`, `070702`, `070707`, binary `\xc7\x71` / `\x71\xc7` | `.cpio` | Newest entry `mtime` |
| **xar** | `xar!` | `.xar`, `.pkg`, `.xip` | Newest `<mtime>` (else `<ctime>`, else TOC creation time) |
| **LZH / LHA** | `-lh?-` style method at offset `2` | `.lzh`, `.lha` | Newest entry time (header levels 0-3) |
| **ARJ** | `\x60\xea` | `.arj` | Newest entry time |
| **ACE** | `**ACE**` at offset `7` | `.ace`, `.cba` | Newest entry time |
| **ARC (SEA)** | `\x1a` + plausible header, **plus** `.arc` extension | `.arc` | Newest entry time |
| **ZOO** | `\xdc\xa7\xc4\xfd` at offset `20` | `.zoo` | Newest directory entry time |
| **StuffIt** | `SIT!`, `ST46`, `StuffIt (c)1997-`, ... | `.sit` | Newest entry modification (or creation) date |
| **ALZip** | `ALZ\x01` | `.alz` | Newest entry time |
| **WARC** | `WARC/` (inside a compressed stream: a full `WARC/<n>.<n>` version line) | `.warc`, `.warc.gz` | Newest `WARC-Date` |
| **ZPAQ** | `7kSt`, `zPQ` | `.zpaq` | Newest journaling transaction date |
| **PDF** | `%PDF-` (within first 1024 bytes) | `.pdf` | `/ModDate`, `/CreationDate`, or XMP modify/create dates via `pypdf` |
| **ISO 9660** | `CD001` at offset `0x8001` / `0x8801` / `0x9001` | `.iso` | Newest file timestamp recursively across all ISO directories (UDF structures for hybrid discs) |
| **UDF** | `BEA01` + `NSR02`/`NSR03` volume descriptors | `.udf`, `.iso` | Newest File Entry modification time |
| **SquashFS / AppImage** | `hsqs` / `sqsh` and vendor magics (`shsq`, `qshs`, `hsqt`, `tqsh`, `sqlz`) with major version 1-4; ELF AppImage type 2 payload | `.squashfs`, `.sfs`, `.snap`, `.AppImage` | Superblock modification time (version 4 `hsqs`/`sqsh` only; other versions and vendor variants are recognised and skipped) |
| **WIM / ESD / SWM** | `MSWIM\x00\x00\x00` | `.wim`, `.esd`, `.swm` | Newest image modification time from the XML table |
| **VHD** | `conectix` footer (last 512 bytes) | `.vhd` | Footer creation time |
| **DMG** | `koly` trailer (last 512 bytes) | `.dmg` | HFS+ volume `modifyDate` |
| **EXIF Images** | JPEG, TIFF/RAW, PNG, WebP, HEIF/AVIF headers | `.jpg`, `.jpeg`, `.tif`, `.tiff`, `.cr2`, `.nef`, `.dng`, `.arw`, `.png`, `.webp`, `.heic`, `.avif` | `DateTimeOriginal` / `DateTimeDigitized` / `Image DateTime` via `exifread` (with `hachoir` fallback) |
| **OpenIOC XML** | `<?xml` / `<ioc` + `<authored_date>` | `.ioc` | `<authored_date>` timestamp |
| **Other Media & Binaries** | `hachoir` binary parser fallback | `.mp4`, `.mov`, `.mkv`, `.avi`, `.mp3`, `.wav`, `.flac`, `.exe`, `.dll`, `.msi`, `.doc`, `.xls`, `.torrent`, ... | `last_modification` or `creation_date` metadata |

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
python -m touch_archive /path/to/archives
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
| `--delete-empty` | `False` | Delete 0-byte files whose extension is flaggable (see Behaviour Notes), plus `.iso` and `.dmg`. |
| `--delete-invalid` | `False` | Prompt to trash or delete files detected as corrupt archives. |
| `--no-trash` | `False` | Permanently delete files instead of using `send2trash` with `--delete-invalid`. |
| `--no-rename-github` | `False` | Disable appending `_YYYY_MM_DD` to GitHub branch ZIP downloads. |
| `--no-hachoir` | `False` | Skip `hachoir` metadata fallback for unrecognized file headers. |
| `-v`, `--verbose` | `False` | Enable `DEBUG`-level output. |
| `-q`, `--quiet` | `False` | Only display warnings and errors. |

---

## Python API

> [!WARNING]
> **3.0 is not backwards compatible with the 2.x Python API.** `scan_path()` and the other 2.x module-level functions are gone. The command-line flags and exit codes are unchanged.

```python
from pathlib import Path

from touch_archive import Scanner, TouchConfig, TouchStats

config = TouchConfig(dry_run=True, rename_github_archives=False)
stats: TouchStats = Scanner(config).scan(Path("/path/to/archives"))
print(f"Processed {stats.processed}, would touch {stats.touched}")
print("Invalid:", stats.invalid_files)
```

- `TouchConfig` is a frozen dataclass of options (`dry_run`, `delete_empty_files`, `delete_invalid_archives`, `use_trash`, `rename_github_archives`, `recursive`, `use_hachoir_fallback`, `interactive`).
- `Scanner(config).scan(path)` walks a file or directory and returns a `TouchStats` (`processed`, `touched`, `skipped`, `renamed`, `deleted_empty`, `invalid_files`).
- `touch_archive.__all__` also exports `FileType`, `FileTypeDetector`, `ArchiveHandler`, `StreamHandler`, `HandlerRegistry`, `REGISTRY`, `CorruptArchiveError` and `TouchArchiveError`.

### Registering a custom handler

A handler maps one or more `FileType` values to the newest timestamp in a file. Return `None` for encrypted or unsupported-but-valid input, raise `CorruptArchiveError` for corrupt structure, and let `OSError` propagate (unreadable is never corrupt). Handlers never touch the filesystem or `TouchStats`.

```python
from pathlib import Path
from typing import ClassVar

from touch_archive import (
    ArchiveHandler,
    CorruptArchiveError,
    FileType,
    HandlerRegistry,
    Scanner,
)
from touch_archive.models import ArchiveSource


class MyPdfHandler(ArchiveHandler):
    """Example: replace the built-in PDF handler in a private registry."""

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.PDF})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        with source.path.open("rb") as fh:
            if not fh.read(5).startswith(b"%PDF-"):
                raise CorruptArchiveError("not a PDF")
        return None


registry = HandlerRegistry()
registry.register(MyPdfHandler)
Scanner(registry=registry).scan(Path("."))
```

`REGISTRY.register(...)` is also usable as a class decorator, but each `FileType` can only be registered once per registry, so overriding a built-in format needs a fresh `HandlerRegistry` as above. New formats need a `FileType` member and a detection rule (`touch_archive.detect.SIGNATURE_RULES`).

A custom `HandlerRegistry` does not affect nested-stream dispatch: the content of a `.tar.gz`, `.cpio.xz` or `.deb` member is always matched against the global `REGISTRY`'s stream handlers. A fresh registry also has no `hachoir` fallback unless you set `registry.fallback` (for example to `touch_archive.handlers.media.HachoirExtractor()`).

---

## Behaviour Notes

- **Symlinks are never followed** (changed from 2.x). Linked files and directories inside the tree are skipped, and a symlink given as the scan target is not scanned.
- **Unreadable is not corrupt.** A file that cannot be read (permission denied, I/O error, vanished mid-scan) is logged as a warning and left alone. It is never flagged as invalid.
- **Only unambiguous extensions can be flagged invalid.** A corrupt archive is reported (and eligible for `--delete-invalid`) only when its extension is in `FLAGGABLE_EXTENSIONS`: ZIP-family containers, tarballs, `.7z`, `.rar`, `.gz`, `.cab`, `.deb`, `.rpm`, `.cpio`, `.xar`, `.lzh`, `.lha`, `.arj`, `.ace`, `.zoo`, `.alz`, `.warc`, `.squashfs`, `.wim` and their relatives. Common ambiguous extensions are deliberately excluded because other software uses them for unrelated data: `.vhd` (VHDL source), `.pkg`, `.arc`, `.a`, `.iso`, `.dmg`, `.sit`, plus `.udf`, `.sfs`, `.snap`, `.esd` and `.ar`. A non-empty file with such an extension is never flagged invalid, whatever its content.
- **`.zpaq` is never flagged.** An encrypted ZPAQ archive has no magic bytes, so an unrecognised `.zpaq` cannot be told apart from a valid encrypted one.
- **`--delete-empty` rule.** A 0-byte file is deleted only when its extension is in `FLAGGABLE_EXTENSIONS` or is `.iso` or `.dmg` (`EMPTY_DELETABLE_EXTENSIONS`). Zero-byte `.vhd`, `.a`, `.ar`, `.pkg`, `.arc`, `.sit`, `.udf`, `.sfs`, `.snap`, `.esd` and `.zpaq` files are left alone.
- **Valid but unsupported files are skipped, not flagged.** InstallShield cabinets (`ISc(` magic, e.g. `data1.cab`), password-protected Office files (`.docx`/`.xlsx`/`.pptx` stored as an OLE2 container, which goes to the `hachoir` fallback), SquashFS images other than version 4, CRX versions other than 2 and 3, and RPM headers or xar tables of contents larger than the 64 MiB allocation cap (when the declared size fits in the file) yield no date and are never reported corrupt.
- **Decompression ratio limit.** Decompression of a compressed stream (gzip, bzip2, xz, lzma, zstd, lzip, LZ4, `.Z`, including `.deb` members) stops once the output passes both 1 GiB and 1000 times the compressed size. The file is then skipped with a warning (`decompression ratio limit`): it is not touched and not reported corrupt.
- **A corrupt file with an unlisted extension is no longer flagged.** 2.x flagged any corrupt ZIP regardless of name; 3.0 flags only the extensions above.
- **Split and truncated archives are not reported as corrupt.** In the sequential legacy formats (LZH, ARJ, ACE, ARC, classic StuffIt, ALZ) a member whose header is complete but whose data runs past the end of the file is taken as the end of a split-archive volume, so multi-volume archives and files truncated inside member data are not reported as corrupt (a truncated header still is).
- **Pure-Python streams over 256 MiB are skipped.** The LZ4, lzip and `.Z` decoders are pure Python; a stream larger than 256 MiB is not decoded and yields no date from its contents.
- **Zstandard** uses `compression.zstd` on Python 3.14+ and `backports.zstd` on older versions; `backports.zstd` is installed automatically there as a dependency of `py7zr`. If neither is importable, `.tar.zst` files are skipped.
- **DOS-time formats** (ZIP, CAB, LZH levels 0-1, ARJ from DOS hosts, ACE, ARC, ZOO, ALZ) store local time with no zone and are interpreted in the machine's local time zone. Dates before 1980-01-01 are treated as invalid and ignored.

---

## Limitations

- **ZPAQ** reads only the journaling transaction dates (the time a transaction was added, not any file's own mtime), located by a heuristic scan for block markers. The parser was validated against files built from the format specification, not real samples. Streaming (non-journaling) ZPAQ archives yield no date.
- **RAR:** the positive path (valid member dates) has no test fixture because no RAR writer was available; it relies on `rarfile` behaving as in 2.x.
- **WARC** dates are record creation times written by the crawler, and the WARC parser was validated on hand-written fixtures only.
- **DMG:** only HFS+/HFSX volumes in zlib, bzip2 or raw chunks are read. APFS images and LZFSE- or LZMA-compressed DMGs return no date. HFS+/bzip2/raw and HFSX cases beyond the one real zlib sample were checked on synthetic fixtures.
- **SquashFS:** only version 4 with the `hsqs`/`sqsh` magic is read; versions 1-3 and vendor variants (`shsq`, `qshs`, `hsqt`, `tqsh`, `sqlz`) are recognised and return no date.
- **InstallShield cabinets** and **password-protected Office files** return no date of their own (Office files may still get one from `hachoir`).
- **Decompression bombs:** a stream that expands past 1 GiB and 1000 times its compressed size is skipped (see Behaviour Notes), so a legitimately extreme ratio yields no date.
- **UDF:** offset-pinning edge cases were validated on synthetic fixtures; only one real hybrid image was available. Images using features not parsed return no date or the volume recording time.
- **StuffIt** dates are stored in the creator's local time with no zone and are read as UTC, so they can be a few hours off. StuffIt 5 and classic layouts were checked by hand-decoding public samples, not against an independent reader.
- **ACE, ALZ, ARC, ZOO** were checked against public sample files by hand-decoding the headers; no independent reader was available for ARC, ZOO or ALZ.

---

## Development & Testing

Run the test suite with `pytest`:

```bash
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

### Building a standalone binary

The release binaries are built by the GitHub workflow
(`.github/workflows/ci-release.yml`) when a `v*` tag is pushed. To build one
locally, run the same command from the project root. It is the same on Linux
and Windows (PowerShell or `cmd`); PyInstaller does not cross-compile, so
build on the platform you want the binary for.

```bash
uv sync
uv run --with pyinstaller pyinstaller --onefile --clean --noconfirm --name touch-archive --collect-submodules hachoir.parser --collect-submodules hachoir.metadata --collect-submodules touch_archive --hidden-import send2trash --exclude-module setuptools --exclude-module pkg_resources --exclude-module _distutils_hack --exclude-module distutils touch_archive/__main__.py
```

The result is `dist/touch-archive` (Linux) or `dist\touch-archive.exe`
(Windows). Only Linux x64 and Windows x64 are built and tested by CI.

---

## Safety Notes

> [!IMPORTANT]
> **Corrupt Archive Detection:** A file is reported invalid only when its extension is flaggable and its structure is bad, but no detector is perfect. Always inspect the reported invalid files (or run with `--dry-run` first) before confirming deletion with `--delete-invalid`, and prefer the trash (the default) over permanent deletion.

## License

`touch-archive` is released under the MIT License; see [LICENSE](LICENSE).
Licences of the redistributed test fixtures and of the runtime dependencies are
listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). The standalone
binary bundles GPL-2.0 (hachoir) and LGPL-2.1-or-later (py7zr and related)
packages, so distributing the binary is subject to the GPL's terms.
