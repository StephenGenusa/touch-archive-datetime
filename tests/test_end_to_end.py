"""End-to-end tests: every complete fixture through the public ``Scanner``."""

from __future__ import annotations

import gzip
import os
import random
import shutil
import subprocess
import sys
import tomllib
from datetime import datetime
from pathlib import Path

import pytest
from conftest import DATA_DIR, NEW_TS

import touch_archive
from touch_archive import REGISTRY, FileType, Scanner, TouchConfig
from touch_archive.models import FLAGGABLE_EXTENSIONS, KNOWN_ARCHIVE_EXTENSIONS

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _local(*parts: int) -> float:
    """Return the POSIX time of a naive local date, as DOS-time formats need."""
    return datetime(*parts).timestamp()  # type: ignore[arg-type]


# Fixture file -> (expected timestamp, name to scan it under or None for the
# neutral ``sample.bin``). Expected values come from tests/data/SOURCES.md.
# ARC is extension-assisted by design, so those two keep ``.arc``.
#
# Deliberately absent (not complete archives with a date, or expecting None):
#   hello.lz, hello.Z, hello_b12.Z, clear_b10.Z   payload-only stream fixtures
#   hello.lz4, hello_bx.lz4, rand_stored.lz4       payload-only stream fixtures
#   pkg_no_time.xar                                 documented as None
#   lha_header0..3.lzh                              newest valid time is None
#                                                   (dates before 1980)
#   dmg_fat_bzip2.dmg, dmg_fat_lzfse.dmg            documented as None
#                                                   (no HFS+ volume header)
FIXTURES: dict[str, tuple[float, str | None]] = {
    "alz_dir_tree.alz": (_local(2026, 7, 27, 1, 50, 6), None),
    "alz_enc_store.alz": (_local(2026, 7, 27, 3, 37, 48), None),
    "default.zoo": (_local(2024, 5, 16, 23, 8, 26), None),
    "disk_7z.wim": (1796446934, None),
    "disk_dynamic.vhd": (1796446941, None),
    "disk_fixed.vhd.gz": (1796446941, None),
    "disk_hybrid_udf.iso.gz": (NEW_TS, None),
    "disk_iso9660.iso": (NEW_TS, None),
    "disk_squashfs.squashfs": (NEW_TS, None),
    "dmg_hfsplus_zlib.dmg": (1491478951, None),
    "fruits.arc": (_local(2021, 11, 25, 14, 57, 46), "sample.arc"),
    "fruits_old.arc": (_local(2021, 11, 25, 13, 39, 30), "sample.arc"),
    "fruits_lvl0.lzh": (_local(2021, 12, 9, 14, 23, 10), None),
    "fruits_lvl1.lzh": (_local(2021, 12, 9, 14, 23, 10), None),
    "fruits_lvl2.lzh": (1639056190, None),
    "hello.arj": (NEW_TS, None),
    "hello.tar.lz": (NEW_TS, None),
    "hello.tar.lz4": (NEW_TS, None),
    "hello.tar.Z": (NEW_TS, None),
    "license1.ace": (_local(2024, 5, 16, 23, 8, 26), None),
    "license_crypted.arj": (_local(2025, 12, 16, 16, 18, 58), None),
    "pkg_cab_1.cab": (_local(2010, 12, 17, 20, 42, 12), None),
    "pkg_cpio_bin_be.cpio": (1240664175, None),
    "pkg_cpio_bin_le.cpio": (1240664175, None),
    "pkg_gzip_cpio.rpm": (1258927645, None),
    "pkg_hello.a": (NEW_TS, None),
    "pkg_hello.deb": (NEW_TS, None),
    "pkg_hello_bin.cpio": (NEW_TS, None),
    "pkg_hello_crc.cpio": (NEW_TS, None),
    "pkg_hello_newc.cpio": (NEW_TS, None),
    "pkg_hello_odc.cpio": (NEW_TS, None),
    "pkg_mtime.xar": (1778696998, None),
    "stuffit45_mac9.sit": (1675464355, None),
    "stuffit45_mac9_password.sit": (1675464355, None),
    "stuffit651_mac9.sit": (1675464355, None),
    "stuffit7_win.sit": (1631920737, None),
}

STALE_TS = 1_000_000_000.0
TOLERANCE = 1.0


def _install(name: str, dest_dir: Path, as_name: str) -> Path:
    """Copy fixture ``name`` into ``dest_dir`` (gunzipping ``.gz`` fixtures)."""
    source = DATA_DIR / name
    dest = dest_dir / as_name
    if name.endswith(".gz") and not name.endswith(".tar.gz"):
        dest.write_bytes(gzip.decompress(source.read_bytes()))
    else:
        shutil.copyfile(source, dest)
    os.utime(dest, (STALE_TS, STALE_TS))
    return dest


def test_fixture_table_matches_data_directory() -> None:
    present = {p.name for p in DATA_DIR.iterdir() if p.name != "SOURCES.md"}
    assert set(FIXTURES) <= present
    assert all((DATA_DIR / name).is_file() for name in FIXTURES)


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_fixture_scanned_under_neutral_name(name: str, tmp_path: Path) -> None:
    expected, scan_name = FIXTURES[name]
    path = _install(name, tmp_path, scan_name or "sample.bin")
    stats = Scanner(TouchConfig(rename_github_archives=False)).scan(tmp_path)
    assert stats.invalid_files == []
    assert abs(os.path.getmtime(path) - expected) <= TOLERANCE
    assert stats.touched == 1


def test_every_file_type_has_a_handler() -> None:
    missing = [ft.name for ft in FileType if REGISTRY.get(ft) is None]
    assert missing == []


def test_flaggable_extensions_are_known_archive_extensions() -> None:
    assert FLAGGABLE_EXTENSIONS <= KNOWN_ARCHIVE_EXTENSIONS


def test_directory_of_all_fixtures_plus_decoys(tmp_path: Path) -> None:
    for index, name in enumerate(sorted(FIXTURES)):
        _, scan_name = FIXTURES[name]
        suffix = ".arc" if scan_name else ".bin"
        _install(name, tmp_path, f"sample_{index:02d}{suffix}")
    decoys = {
        "design.vhd": b"library ieee;\nuse ieee.std_logic_1164.all;\n"
        b"entity top is end entity;\n",
        "notes.arc": b"These are plain notes, not an ARC archive.\n",
        "setup.pkg": random.Random(7).randbytes(4096),
        "libfoo.a": b"int foo(void);\n",
    }
    for name, data in decoys.items():
        path = tmp_path / name
        path.write_bytes(data)
        os.utime(path, (STALE_TS, STALE_TS))
    stats = Scanner(TouchConfig(rename_github_archives=False)).scan(tmp_path)
    assert stats.touched == len(FIXTURES)
    assert stats.invalid_files == []
    for name in decoys:
        assert os.path.getmtime(tmp_path / name) == STALE_TS


def test_version_matches_pyproject() -> None:
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text("utf-8"))
    assert touch_archive.__version__ == "3.0.0"
    assert touch_archive.__version__ == pyproject["project"]["version"]


def test_every_public_name_is_importable() -> None:
    for name in touch_archive.__all__:
        assert hasattr(touch_archive, name), name


def test_dry_run_changes_no_mtime(tmp_path: Path) -> None:
    paths = [
        _install(name, tmp_path, f"sample_{i}.bin")
        for i, name in enumerate(("pkg_hello.deb", "hello.arj", "pkg_hello.a"))
    ]
    stats = Scanner(TouchConfig(dry_run=True)).scan(tmp_path)
    assert stats.touched == len(paths)
    assert [os.path.getmtime(p) for p in paths] == [STALE_TS] * len(paths)


def test_python_dash_m_help_exits_zero() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "touch_archive", "--help"],
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0


def test_console_script_help_exits_zero() -> None:
    script = shutil.which("touch-archive", path=str(Path(sys.executable).parent))
    if script is None:
        pytest.skip("touch-archive console script is not installed")
    result = subprocess.run(
        [script, "--help"], capture_output=True, check=False, timeout=60
    )
    assert result.returncode == 0
