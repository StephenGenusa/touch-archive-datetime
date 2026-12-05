import struct
from datetime import UTC, date, datetime

from touch_archive.timestamps import (
    datetime_to_timestamp,
    dos_datetime_to_timestamp,
    dos_u32_to_timestamp,
    ecma167_to_timestamp,
    mac_hfs_to_timestamp,
    newest_valid,
    parse_iso_datetime,
    vhd_epoch_to_timestamp,
    windows_filetime_to_timestamp,
)

OLD_TS = 981173106
NEW_TS = 1433664550


def test_datetime_to_timestamp() -> None:
    assert datetime_to_timestamp(None) is None
    naive = datetime(2015, 6, 7, 8, 9, 10)
    assert datetime_to_timestamp(naive) == naive.timestamp()
    assert datetime_to_timestamp(date(2015, 6, 7)) == datetime(2015, 6, 7).timestamp()


def test_dos_datetime() -> None:
    expected = datetime(2015, 6, 7, 8, 9, 20).timestamp()
    assert dos_datetime_to_timestamp(0x46C7, 0x412A) == expected
    assert dos_datetime_to_timestamp(0, 0) is None
    assert dos_datetime_to_timestamp(0x47A0, 0) is None  # month 13


def test_dos_u32() -> None:
    assert dos_u32_to_timestamp(0x46C7412A) == dos_datetime_to_timestamp(0x46C7, 0x412A)
    assert dos_u32_to_timestamp(
        0x412A46C7, date_high=False
    ) == dos_datetime_to_timestamp(0x46C7, 0x412A)


def test_windows_filetime() -> None:
    assert windows_filetime_to_timestamp(116444736000000000) == 0.0
    assert windows_filetime_to_timestamp(130781381500000000) == NEW_TS
    assert windows_filetime_to_timestamp(0) is None


def test_mac_hfs() -> None:
    assert mac_hfs_to_timestamp(NEW_TS + 2082844800) == NEW_TS
    assert mac_hfs_to_timestamp(0) is None


def test_vhd_epoch() -> None:
    assert vhd_epoch_to_timestamp(NEW_TS - 946684800) == NEW_TS
    assert vhd_epoch_to_timestamp(0) is None


def test_ecma167() -> None:
    fmt = "<HhBBBBBBBB"
    assert (
        ecma167_to_timestamp(struct.pack(fmt, 0x1000, 2015, 6, 7, 8, 9, 10, 0, 0, 0))
        == NEW_TS
    )
    utc_plus_one = struct.pack(fmt, 0x1000 | 60, 2015, 6, 7, 9, 9, 10, 0, 0, 0)
    assert ecma167_to_timestamp(utc_plus_one) == NEW_TS
    assert ecma167_to_timestamp(b"\x00" * 12) is None


def test_parse_iso_datetime() -> None:
    assert parse_iso_datetime("2015-06-07T08:09:10Z") == NEW_TS
    assert parse_iso_datetime("20150607080910") == NEW_TS
    assert parse_iso_datetime("not a date") is None


def test_newest_valid() -> None:
    candidates = [None, OLD_TS, NEW_TS, 4354819200.0, 0.0, 100.0]
    assert newest_valid(candidates, now=NEW_TS + 1) == NEW_TS
    assert newest_valid([None, 0.0]) is None


def test_parse_iso_datetime_rejects_short_text() -> None:
    assert parse_iso_datetime("12") is None
    assert parse_iso_datetime("June") is None


def test_ecma167_negative_timezone() -> None:
    raw = struct.pack(
        "<HhBBBBBBBB", 0x1000 | (-300 & 0x0FFF), 2015, 6, 7, 3, 9, 10, 0, 0, 0
    )
    assert ecma167_to_timestamp(raw) == NEW_TS


def test_ecma167_invalid_month() -> None:
    raw = struct.pack("<HhBBBBBBBB", 0x1000, 2015, 13, 7, 8, 9, 10, 0, 0, 0)
    assert ecma167_to_timestamp(raw) is None


def test_newest_valid_default_now() -> None:
    assert newest_valid([OLD_TS, NEW_TS, 4354819200.0]) == NEW_TS


def test_datetime_to_timestamp_aware() -> None:
    aware = datetime(2015, 6, 7, 8, 9, 10, tzinfo=UTC)
    assert datetime_to_timestamp(aware) == NEW_TS
