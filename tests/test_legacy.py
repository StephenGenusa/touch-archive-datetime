"""Tests for the legacy archiver handlers (LZH, ARJ, ACE, ARC, ZOO, SIT, ALZ)."""

from __future__ import annotations

import logging
import struct
import time
from datetime import datetime
from pathlib import Path

import pytest
from conftest import (
    MAX_CALL_SECONDS,
    NEW_TS,
    OLD_TS,
    assert_robust,
    data_path,
    make_source,
    write_file,
)
from legacy_builders import (
    ALZ_HEAD,
    ALZ_TAIL,
    ARC_END,
    ARJ_DOS,
    ARJ_END,
    ARJ_UNIX,
    NEW_DT,
    OLD_DT,
    ZOO_ENTRY,
    ace_file32,
    ace_file64,
    ace_main,
    alz_entry,
    arc_entry,
    arj_file,
    arj_main,
    build_sit,
    build_sit5,
    build_zoo,
    dos_u32,
    lzh_level0,
    lzh_level1,
    lzh_level2,
    lzh_level3,
    mac,
    sit5_entry,
    sit_entry,
)

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.handlers.legacy import (
    AceHandler,
    AlzHandler,
    ArcHandler,
    ArjHandler,
    LzhHandler,
    StuffItHandler,
    ZooHandler,
)
from touch_archive.models import FileType

OLD_LOCAL = OLD_DT.timestamp()
NEW_LOCAL = NEW_DT.timestamp()


def local(*parts: int) -> float:
    """Return the POSIX time of a naive local datetime."""
    return datetime(*parts).timestamp()  # type: ignore[arg-type]


def run(
    handler: ArchiveHandler,
    file_type: FileType,
    tmp_path: Path,
    data: bytes,
    name: str = "a.bin",
) -> float | None:
    """Write ``data`` and run ``handler`` on it."""
    path = write_file(tmp_path, name, data)
    return handler.newest_timestamp(make_source(path, file_type))


def run_fixture(
    handler: ArchiveHandler, file_type: FileType, name: str
) -> float | None:
    """Run ``handler`` on a committed fixture."""
    return handler.newest_timestamp(make_source(data_path(name), file_type))


def entry_times(handler: LzhHandler, name: str) -> set[float | None]:
    """Return the per-entry times the LZH handler reads from a fixture."""
    with BinaryReader.open(data_path(name)) as reader:
        return set(handler.scan(reader).entries)


def timed(
    handler: ArchiveHandler,
    file_type: FileType,
    tmp_path: Path,
    data: bytes,
) -> tuple[float | None, bool]:
    """Run a handler, returning ``(result, raised_corrupt)`` within the limit."""
    start = time.monotonic()
    try:
        result, raised = run(handler, file_type, tmp_path, data), False
    except CorruptArchiveError:
        result, raised = None, True
    assert time.monotonic() - start < MAX_CALL_SECONDS
    return result, raised


# --------------------------------------------------------------------- LZH


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("fruits_lvl0.lzh", local(2021, 12, 9, 14, 23, 10)),
        ("fruits_lvl1.lzh", local(2021, 12, 9, 14, 23, 10)),
        ("fruits_lvl2.lzh", 1639056190.0),
    ],
)
def test_lzh_real_fixtures(name: str, expected: float) -> None:
    assert run_fixture(LzhHandler(), FileType.LZH, name) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("lha_header0.lzh", {86401.0, 172802.0}),
        ("lha_header1.lzh", {86401.0, 172802.0}),
        ("lha_header2.lzh", {86401.0, 172802.0}),
        ("lha_header3.lzh", {86401.0}),  # made on Windows: no symlinks
    ],
)
def test_lzh_libarchive_levels_read_unix_times(name: str, expected: set[float]) -> None:
    # Oracle: libarchive asserts 86401 (dirs, files) and 172802 (symlinks).
    assert entry_times(LzhHandler(), name) == expected
    # Both are before MIN_VALID_TIMESTAMP, so the file is not touched.
    assert run_fixture(LzhHandler(), FileType.LZH, name) is None


def test_lzh_level0_dos_time(tmp_path: Path) -> None:
    data = lzh_level0(b"new.txt", NEW_DT, b"n") + lzh_level0(b"old.txt", OLD_DT, b"o")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == NEW_LOCAL


def test_lzh_level0_unix_extension_overrides_dos(tmp_path: Path) -> None:
    data = lzh_level0(b"old.txt", NEW_DT, b"o", unix=OLD_TS) + b"\x00"
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == float(OLD_TS)


def test_lzh_level1_without_extension_uses_dos(tmp_path: Path) -> None:
    data = lzh_level1(b"old.txt", OLD_DT, b"o") + lzh_level1(b"new.txt", NEW_DT, b"n")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == NEW_LOCAL


def test_lzh_level1_unix_extension_overrides_dos(tmp_path: Path) -> None:
    data = lzh_level1(b"a.txt", NEW_DT, b"abc", ext54=OLD_TS) + b"\x00"
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == float(OLD_TS)


def test_lzh_level2_unix_time(tmp_path: Path) -> None:
    data = lzh_level2(b"new.txt", NEW_TS, b"n") + lzh_level2(b"old.txt", OLD_TS, b"o")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == float(NEW_TS)


def test_lzh_level3_unix_time(tmp_path: Path) -> None:
    data = lzh_level3(b"old.txt", OLD_TS, b"o") + lzh_level3(b"new.txt", NEW_TS, b"n")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == float(NEW_TS)


def test_lzh_mixed_levels_without_end_marker(tmp_path: Path) -> None:
    data = lzh_level0(b"old.txt", OLD_DT, b"o") + lzh_level2(b"new.txt", NEW_TS, b"n")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == float(NEW_TS)


def test_lzh_zero_header_length_mid_file_ends_walk(tmp_path: Path) -> None:
    data = lzh_level2(b"old.txt", OLD_TS, b"o") + b"\x00" + b"\xff" * 40
    result, raised = timed(LzhHandler(), FileType.LZH, tmp_path, data)
    assert not raised
    assert result == float(OLD_TS)


def test_lzh_data_past_eof_is_volume_boundary(tmp_path: Path) -> None:
    data = lzh_level2(b"old.txt", OLD_TS, b"o") + lzh_level2(b"n", NEW_TS, b"x" * 50)
    assert run(LzhHandler(), FileType.LZH, tmp_path, data[:-10]) == float(NEW_TS)


def test_lzh_truncated_header_is_corrupt(tmp_path: Path) -> None:
    first = lzh_level2(b"old.txt", OLD_TS, b"o")
    data = first + lzh_level2(b"n", NEW_TS, b"x" * 50)
    with pytest.raises(CorruptArchiveError):
        run(LzhHandler(), FileType.LZH, tmp_path, data[: len(first) + 10])


def test_lzh_level0_without_crc(tmp_path: Path) -> None:
    data = lzh_level0(b"new.txt", NEW_DT, b"n", method=b"-lz4-", crc=False) + b"\x00"
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == NEW_LOCAL


def test_lzh_level0_mixed_crc_and_crc_less(tmp_path: Path) -> None:
    data = (
        lzh_level0(b"old.txt", OLD_DT, b"o", method=b"-lz5-", crc=False)
        + lzh_level0(b"new.txt", NEW_DT, b"n")
        + b"\x00"
    )
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == NEW_LOCAL


def test_lzh_unknown_level_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(lzh_level2(b"old.txt", OLD_TS, b"o"))
    data[20] = 7
    with pytest.raises(CorruptArchiveError):
        run(LzhHandler(), FileType.LZH, tmp_path, bytes(data))


# --------------------------------------------------------------------- ARJ


def test_arj_real_unix_host_fixture() -> None:
    # Oracle: `arj v` (7-Zip misreads UNIX-host ARJ times as DOS).
    assert run_fixture(ArjHandler(), FileType.ARJ, "hello.arj") == float(NEW_TS)


def test_arj_real_dos_host_encrypted_fixture() -> None:
    # Oracle: `7z l -slt` and `arj v`: LICENSE 2025-12-16 16:18:58 (local).
    expected = local(2025, 12, 16, 16, 18, 58)
    assert run_fixture(ArjHandler(), FileType.ARJ, "license_crypted.arj") == expected


def test_arj_dos_host_newest_file(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_DOS, dos_u32(OLD_DT), dos_u32(OLD_DT))
        + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new")
        + arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old", flags=0x01)
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


def test_arj_unix_host_reads_unix_seconds(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_UNIX, OLD_TS, OLD_TS)
        + arj_file(ARJ_UNIX, OLD_TS, b"old")
        + arj_file(ARJ_UNIX, NEW_TS, b"new")
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == float(NEW_TS)


def test_arj_main_header_date_only(tmp_path: Path) -> None:
    data = arj_main(ARJ_DOS, dos_u32(OLD_DT), dos_u32(NEW_DT)) + ARJ_END
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


def test_arj_file_date_preferred_over_main(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_DOS, dos_u32(NEW_DT), dos_u32(NEW_DT))
        + arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old")
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == OLD_LOCAL


def test_arj_extended_headers_are_skipped(tmp_path: Path) -> None:
    entry = bytearray(arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old"))
    # Replace the empty extended-header chain with one 3-byte header.
    ext = struct.pack("<H", 3) + b"abc" + b"\x00" * 4 + b"\x00\x00"
    split = len(entry) - 3 - 2
    patched = bytes(entry[:split]) + ext + bytes(entry[split + 2 :])
    data = (
        arj_main(ARJ_DOS, 0, 0)
        + patched
        + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new")
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


def test_arj_basic_header_larger_than_file(tmp_path: Path) -> None:
    data = bytearray(arj_main(ARJ_DOS, dos_u32(OLD_DT), dos_u32(OLD_DT)) + ARJ_END)
    data[2:4] = struct.pack("<H", 2600)
    result, raised = timed(ArjHandler(), FileType.ARJ, tmp_path, bytes(data))
    assert raised


def test_arj_data_past_eof_is_volume_boundary(tmp_path: Path) -> None:
    # Cut in the middle of the only member's 3959 data bytes.
    data = data_path("license_crypted.arj").read_bytes()[:2000]
    expected = local(2025, 12, 16, 16, 18, 58)
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == expected


def test_arj_truncated_header_is_corrupt(tmp_path: Path) -> None:
    # The file header starts at 0x39; cut inside it.
    data = data_path("license_crypted.arj").read_bytes()[:0x45]
    with pytest.raises(CorruptArchiveError):
        run(ArjHandler(), FileType.ARJ, tmp_path, data)


def test_arj_missing_end_marker_at_boundary(tmp_path: Path) -> None:
    data = arj_main(ARJ_DOS, 0, 0) + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new")
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


# --------------------------------------------------------------------- ACE


def test_ace_real_fixture() -> None:
    # Oracle: `uv run --with acefile`: LICENSE 2024-05-16 23:08:26 (local).
    expected = local(2024, 5, 16, 23, 8, 26)
    assert run_fixture(AceHandler(), FileType.ACE, "license1.ace") == expected


def test_ace_newest_file_over_main(tmp_path: Path) -> None:
    data = (
        ace_main(dos_u32(datetime(2020, 1, 1)))
        + ace_file32(dos_u32(NEW_DT), b"new")
        + ace_file32(dos_u32(OLD_DT), b"old", flags=0x4001)
    )
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == NEW_LOCAL


def test_ace_file64_header(tmp_path: Path) -> None:
    data = (
        ace_main(dos_u32(OLD_DT))
        + ace_file32(dos_u32(OLD_DT), b"old")
        + ace_file64(dos_u32(NEW_DT), b"newer")
    )
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == NEW_LOCAL


def test_ace_main_header_fallback(tmp_path: Path) -> None:
    data = ace_main(dos_u32(NEW_DT))
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == NEW_LOCAL


def test_ace_zero_head_size(tmp_path: Path) -> None:
    data = ace_main(dos_u32(OLD_DT)) + struct.pack("<HH", 0, 0) + b"\x00" * 20
    result, raised = timed(AceHandler(), FileType.ACE, tmp_path, data)
    assert raised


def test_ace_data_past_eof_is_volume_boundary(tmp_path: Path) -> None:
    # The file header ends at 0x5f; its 3952 data bytes follow. Cut inside them.
    data = data_path("license1.ace").read_bytes()[:2000]
    expected = local(2024, 5, 16, 23, 8, 26)
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == expected


def test_ace_truncated_header_is_corrupt(tmp_path: Path) -> None:
    data = data_path("license1.ace").read_bytes()[:0x50]
    with pytest.raises(CorruptArchiveError):
        run(AceHandler(), FileType.ACE, tmp_path, data)


# --------------------------------------------------------------------- ARC


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("fruits.arc", local(2021, 11, 25, 14, 57, 46)),
        ("fruits_old.arc", local(2021, 11, 25, 13, 39, 30)),
    ],
)
def test_arc_real_fixtures(name: str, expected: float) -> None:
    assert run_fixture(ArcHandler(), FileType.ARC, name) == expected


def test_arc_method1_and_method2_entries(tmp_path: Path) -> None:
    data = arc_entry(1, NEW_DT, b"new") + arc_entry(2, OLD_DT, b"old") + ARC_END
    assert run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc") == NEW_LOCAL
    data = arc_entry(1, OLD_DT, b"old") + arc_entry(8, NEW_DT, b"new") + ARC_END
    assert run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc") == NEW_LOCAL


def test_arc_missing_end_marker_at_boundary(tmp_path: Path) -> None:
    data = arc_entry(2, NEW_DT, b"new")
    assert run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc") == NEW_LOCAL


def test_arc_bad_marker_is_corrupt(tmp_path: Path) -> None:
    data = arc_entry(2, OLD_DT, b"old") + b"\x00\x02" + b"\x00" * 30
    with pytest.raises(CorruptArchiveError):
        run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc")


def test_arc_data_past_eof_is_volume_boundary(tmp_path: Path) -> None:
    data = arc_entry(2, OLD_DT, b"old") + arc_entry(2, NEW_DT, b"n" * 30)
    assert run(ArcHandler(), FileType.ARC, tmp_path, data[:-3], "a.arc") == NEW_LOCAL


def test_arc_truncated_header_is_corrupt(tmp_path: Path) -> None:
    first = arc_entry(2, OLD_DT, b"old")
    data = first + arc_entry(2, NEW_DT, b"n" * 30)
    with pytest.raises(CorruptArchiveError):
        run(ArcHandler(), FileType.ARC, tmp_path, data[: len(first) + 10], "a.arc")


# --------------------------------------------------------------------- ZOO


def test_zoo_real_fixture() -> None:
    # Oracle: hex dump checked against unarc-rs zoo/dirent.rs field list.
    expected = local(2024, 5, 16, 23, 8, 26)
    assert run_fixture(ZooHandler(), FileType.ZOO, "default.zoo") == expected


def test_zoo_newest_live_entry(tmp_path: Path) -> None:
    data = build_zoo([(OLD_DT, 0), (NEW_DT, 0)])
    assert run(ZooHandler(), FileType.ZOO, tmp_path, data) == NEW_LOCAL


def test_zoo_deleted_newest_entry_is_ignored(tmp_path: Path) -> None:
    data = build_zoo([(OLD_DT, 0), (NEW_DT, 1)])
    assert run(ZooHandler(), FileType.ZOO, tmp_path, data) == OLD_LOCAL


def test_zoo_short_dummy_end_entry(tmp_path: Path) -> None:
    data = build_zoo([(NEW_DT, 0)])
    data = data[: -ZOO_ENTRY + 10]
    assert run(ZooHandler(), FileType.ZOO, tmp_path, data) == NEW_LOCAL


def test_zoo_inconsistent_start_is_logged_not_corrupt(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    data = bytearray(build_zoo([(NEW_DT, 0)]))
    data[28:32] = struct.pack("<i", -5)
    with caplog.at_level(logging.DEBUG, logger="touch_archive"):
        assert run(ZooHandler(), FileType.ZOO, tmp_path, bytes(data)) == NEW_LOCAL
    assert "zoo_minus" in caplog.text


def test_zoo_entry_pointing_at_itself(tmp_path: Path) -> None:
    data = bytearray(build_zoo([(OLD_DT, 0), (NEW_DT, 0)]))
    second = 34 + ZOO_ENTRY
    data[second + 6 : second + 10] = struct.pack("<I", second)
    result, raised = timed(ZooHandler(), FileType.ZOO, tmp_path, bytes(data))
    assert raised


def test_zoo_entry_pointing_at_earlier_entry(tmp_path: Path) -> None:
    data = bytearray(build_zoo([(OLD_DT, 0), (NEW_DT, 0)]))
    second = 34 + ZOO_ENTRY
    data[second + 6 : second + 10] = struct.pack("<I", 34)
    result, raised = timed(ZooHandler(), FileType.ZOO, tmp_path, bytes(data))
    assert raised


# ---------------------------------------------------------------- StuffIt


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("stuffit45_mac9.sit", 1675464355.0),
        ("stuffit45_mac9_password.sit", 1675464355.0),
        ("stuffit651_mac9.sit", 1675464355.0),
        ("stuffit7_win.sit", 1631920737.0),
    ],
)
def test_sit_real_fixtures(name: str, expected: float) -> None:
    # Oracle: hex dump checked against XADMaster's parser field lists.
    assert run_fixture(StuffItHandler(), FileType.SIT, name) == expected


def test_sit_classic_newest_entry(tmp_path: Path) -> None:
    data = build_sit(
        [
            sit_entry(mac(OLD_TS), rsrc=b"r" * 7, data=b"d" * 3),
            sit_entry(mac(NEW_TS), data=b"x"),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit_classic_folder_markers_have_no_payload(tmp_path: Path) -> None:
    start = bytearray(sit_entry(mac(OLD_TS), method=0x20))
    struct.pack_into(">II", start, 92, 999, 999)  # sizes ignored for folders
    end = bytearray(sit_entry(0, method=0x21))
    data = build_sit([bytes(start), sit_entry(mac(NEW_TS), data=b"x"), bytes(end)])
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit_classic_creation_date_fallback(tmp_path: Path) -> None:
    data = build_sit([sit_entry(0, created=mac(NEW_TS))])
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit_classic_data_past_eof_is_volume_boundary(tmp_path: Path) -> None:
    data = build_sit([sit_entry(mac(OLD_TS), data=b"x" * 40)])
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data[:-10]) == float(OLD_TS)


def test_sit_classic_truncated_header_is_corrupt(tmp_path: Path) -> None:
    data = build_sit([sit_entry(mac(OLD_TS), data=b"x"), sit_entry(mac(NEW_TS))])
    with pytest.raises(CorruptArchiveError):
        run(StuffItHandler(), FileType.SIT, tmp_path, data[: 22 + 113 + 50])


def test_sit5_siblings_and_children(tmp_path: Path) -> None:
    # 100: folder (child 148, next 196); 148: child file; 196: root file.
    data = build_sit5(
        [
            sit5_entry(modified=mac(OLD_TS), next_offset=196, child=148, flags=0x40),
            sit5_entry(modified=mac(NEW_TS)),
            sit5_entry(modified=mac(OLD_TS)),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit5_folder_end_marker_child_ignored(tmp_path: Path) -> None:
    data = build_sit5(
        [
            sit5_entry(modified=mac(NEW_TS), next_offset=148),
            sit5_entry(modified=0, child=0xFFFFFFFF, flags=0x40),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit5_folder_end_entry_next_not_followed(tmp_path: Path) -> None:
    # 100: folder (child 148, next 244); 148: child (next 196);
    # 196: folder-end entry whose next also points at 244; 244: sibling.
    data = build_sit5(
        [
            sit5_entry(modified=mac(OLD_TS), next_offset=244, child=148, flags=0x40),
            sit5_entry(modified=mac(OLD_TS), next_offset=196),
            sit5_entry(modified=0, next_offset=244, child=0xFFFFFFFF, flags=0x40),
            sit5_entry(modified=mac(NEW_TS)),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit5_sibling_cycle(tmp_path: Path) -> None:
    data = build_sit5(
        [
            sit5_entry(modified=mac(OLD_TS), next_offset=148),
            sit5_entry(modified=mac(NEW_TS), next_offset=100),
        ]
    )
    result, raised = timed(StuffItHandler(), FileType.SIT, tmp_path, data)
    assert raised


def test_sit5_bad_signature_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(build_sit5([sit5_entry(modified=mac(NEW_TS))]))
    data[100] = 0
    with pytest.raises(CorruptArchiveError):
        run(StuffItHandler(), FileType.SIT, tmp_path, bytes(data))


# --------------------------------------------------------------------- ALZ


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("alz_dir_tree.alz", local(2026, 7, 27, 1, 50, 6)),
        ("alz_enc_store.alz", local(2026, 7, 27, 3, 37, 48)),
    ],
)
def test_alz_real_fixtures(name: str, expected: float) -> None:
    # Oracle: hex dump checked against alkegi/unalz src/archive.rs.
    assert run_fixture(AlzHandler(), FileType.ALZ, name) == expected


@pytest.mark.parametrize("width", [1, 2, 4, 8])
def test_alz_size_field_widths(tmp_path: Path, width: int) -> None:
    data = (
        ALZ_HEAD
        + alz_entry(OLD_DT, b"old", width)
        + alz_entry(NEW_DT, b"newer", width)
        + alz_entry(OLD_DT, b"", 0)
        + ALZ_TAIL
    )
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == NEW_LOCAL


def test_alz_encrypted_entry_header_skipped(tmp_path: Path) -> None:
    data = (
        ALZ_HEAD
        + alz_entry(OLD_DT, b"old", 2, encrypted=True)
        + alz_entry(NEW_DT, b"new", 2, encrypted=True)
        + ALZ_TAIL
    )
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == NEW_LOCAL


def test_alz_bad_width_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(ALZ_HEAD + alz_entry(OLD_DT, b"old", 1) + ALZ_TAIL)
    data[8 + 11] = 0x30
    with pytest.raises(CorruptArchiveError):
        run(AlzHandler(), FileType.ALZ, tmp_path, bytes(data))


def test_alz_unknown_signature_is_corrupt(tmp_path: Path) -> None:
    data = ALZ_HEAD + alz_entry(OLD_DT, b"old", 1) + b"XYZ\x01" + b"\x00" * 20
    with pytest.raises(CorruptArchiveError):
        run(AlzHandler(), FileType.ALZ, tmp_path, data)


def test_alz_data_past_eof_is_volume_boundary(tmp_path: Path) -> None:
    # The only member's 3600 data bytes start at 51; cut inside them.
    data = data_path("alz_enc_store.alz").read_bytes()[:2000]
    expected = local(2026, 7, 27, 3, 37, 48)
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == expected


def test_alz_truncated_header_is_corrupt(tmp_path: Path) -> None:
    data = data_path("alz_enc_store.alz").read_bytes()[:20]
    with pytest.raises(CorruptArchiveError):
        run(AlzHandler(), FileType.ALZ, tmp_path, data)


def test_alz_eof_at_boundary(tmp_path: Path) -> None:
    data = ALZ_HEAD + alz_entry(NEW_DT, b"new", 4)
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == NEW_LOCAL


# ------------------------------------------------------------ registration

HANDLERS: list[tuple[type[ArchiveHandler], FileType]] = [
    (LzhHandler, FileType.LZH),
    (ArjHandler, FileType.ARJ),
    (AceHandler, FileType.ACE),
    (ArcHandler, FileType.ARC),
    (ZooHandler, FileType.ZOO),
    (StuffItHandler, FileType.SIT),
    (AlzHandler, FileType.ALZ),
]


@pytest.mark.parametrize(("handler_cls", "file_type"), HANDLERS)
def test_registry(handler_cls: type[ArchiveHandler], file_type: FileType) -> None:
    assert isinstance(REGISTRY.get(file_type), handler_cls)


@pytest.mark.parametrize(("handler_cls", "file_type"), HANDLERS)
def test_unreadable_file_raises_oserror(
    tmp_path: Path, handler_cls: type[ArchiveHandler], file_type: FileType
) -> None:
    from touch_archive.models import ArchiveSource

    source = ArchiveSource(tmp_path / "missing", ".bin", file_type, 100)
    with pytest.raises(OSError):
        handler_cls().newest_timestamp(source)


FIXTURES: list[tuple[type[ArchiveHandler], FileType, str]] = [
    (LzhHandler, FileType.LZH, "lha_header0.lzh"),
    (LzhHandler, FileType.LZH, "lha_header1.lzh"),
    (LzhHandler, FileType.LZH, "lha_header2.lzh"),
    (LzhHandler, FileType.LZH, "lha_header3.lzh"),
    (LzhHandler, FileType.LZH, "fruits_lvl0.lzh"),
    (LzhHandler, FileType.LZH, "fruits_lvl1.lzh"),
    (LzhHandler, FileType.LZH, "fruits_lvl2.lzh"),
    (ArjHandler, FileType.ARJ, "hello.arj"),
    (ArjHandler, FileType.ARJ, "license_crypted.arj"),
    (AceHandler, FileType.ACE, "license1.ace"),
    (ArcHandler, FileType.ARC, "fruits.arc"),
    (ArcHandler, FileType.ARC, "fruits_old.arc"),
    (ZooHandler, FileType.ZOO, "default.zoo"),
    (StuffItHandler, FileType.SIT, "stuffit45_mac9.sit"),
    (StuffItHandler, FileType.SIT, "stuffit45_mac9_password.sit"),
    (StuffItHandler, FileType.SIT, "stuffit651_mac9.sit"),
    (StuffItHandler, FileType.SIT, "stuffit7_win.sit"),
    (AlzHandler, FileType.ALZ, "alz_dir_tree.alz"),
    (AlzHandler, FileType.ALZ, "alz_enc_store.alz"),
]


@pytest.mark.parametrize(("handler_cls", "file_type", "name"), FIXTURES)
def test_fixtures_are_robust(
    tmp_path: Path, handler_cls: type[ArchiveHandler], file_type: FileType, name: str
) -> None:
    data = data_path(name).read_bytes()
    assert_robust(handler_cls(), file_type, data, tmp_path, name=name)


def test_synthetic_archives_are_robust(tmp_path: Path) -> None:
    cases: list[tuple[ArchiveHandler, FileType, bytes]] = [
        (LzhHandler(), FileType.LZH, lzh_level1(b"a", OLD_DT, b"x", ext54=NEW_TS)),
        (LzhHandler(), FileType.LZH, lzh_level3(b"a", NEW_TS, b"x") + b"\x00"),
        (
            ArjHandler(),
            FileType.ARJ,
            arj_main(0, 0, 0) + arj_file(0, dos_u32(NEW_DT), b"n") + ARJ_END,
        ),
        (AceHandler(), FileType.ACE, ace_main(0) + ace_file64(dos_u32(NEW_DT), b"n")),
        (ZooHandler(), FileType.ZOO, build_zoo([(OLD_DT, 0), (NEW_DT, 1)])),
        (
            StuffItHandler(),
            FileType.SIT,
            build_sit5(
                [
                    sit5_entry(
                        modified=mac(OLD_TS), next_offset=196, child=148, flags=0x40
                    ),
                    sit5_entry(modified=mac(NEW_TS)),
                    sit5_entry(modified=mac(OLD_TS)),
                ]
            ),
        ),
        (AlzHandler(), FileType.ALZ, ALZ_HEAD + alz_entry(NEW_DT, b"n", 8) + ALZ_TAIL),
    ]
    for handler, file_type, data in cases:
        assert_robust(handler, file_type, data, tmp_path)
