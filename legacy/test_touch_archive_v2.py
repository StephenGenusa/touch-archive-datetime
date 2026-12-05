"""Unit tests for ``touch_archive`` header detection, format handlers, and CLI."""

from __future__ import annotations

import datetime
import gzip
import io
import os
import struct
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import py7zr
import pypdf
import pytest

import touch_archive as ta

try:
    from compression import zstd
except ImportError:
    from backports import zstd  # type: ignore[no-redef]


def _make_zip(
    path: Path,
    entries: list[tuple[str, bytes, tuple[int, int, int, int, int, int]]],
) -> None:
    """Create a ZIP archive at ``path`` with explicit member timestamps."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, dt_tuple in entries:
            info = zipfile.ZipInfo(name, date_time=dt_tuple)
            zf.writestr(info, data)


def _make_tar(
    path: Path,
    mode: str,
    entries: list[tuple[str, bytes, int]],
) -> None:
    """Create a TAR archive at ``path`` with explicit member mtimes."""
    with tarfile.open(path, mode) as tf:
        for name, data, mtime in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = mtime
            tf.addfile(info, io.BytesIO(data))


def _make_jpeg_with_exif_date(date_ascii: str) -> bytes:
    """Build a minimal valid JPEG containing an EXIF ``DateTimeOriginal`` tag."""
    date_bytes = date_ascii.encode("ascii") + b"\x00"
    ifd0 = (
        struct.pack("<H", 1)
        + struct.pack("<HHII", 0x8769, 4, 1, 26)
        + struct.pack("<I", 0)
    )
    exif_ifd = (
        struct.pack("<H", 1)
        + struct.pack("<HHII", 0x9003, 2, len(date_bytes), 44)
        + struct.pack("<I", 0)
    )
    tiff_data = b"II" + struct.pack("<HI", 42, 8) + ifd0 + exif_ifd + date_bytes
    app1_payload = b"Exif\x00\x00" + tiff_data
    app1_segment = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    return b"\xff\xd8" + app1_segment + b"\xff\xd9"


def test_splitext_multi_part() -> None:
    """Verify multi-part archive extensions preserve casing and full suffixes."""
    assert ta.splitext("archive.tar.gz") == ("archive", ".tar.gz")
    assert ta.splitext("archive.TAR.BZ2") == ("archive", ".TAR.BZ2")
    assert ta.splitext("archive.tar.xz") == ("archive", ".tar.xz")
    assert ta.splitext("archive.tar.zst") == ("archive", ".tar.zst")
    assert ta.splitext("firmware.puf") == ("firmware", ".puf")
    assert ta.splitext("program.lpz") == ("program", ".lpz")


def test_zip_header_detection_puf_lpz_and_unknown_extension(tmp_path: Path) -> None:
    """Detect ZIP-based containers by header regardless of extension."""
    dt_old = (2021, 3, 15, 10, 0, 0)
    dt_new = (2023, 7, 20, 14, 30, 0)
    expected_ts = datetime.datetime(*dt_new).timestamp()

    for filename in (
        "firmware.puf",
        "program.lpz",
        "mystery_archive.customext",
        "no_extension",
    ):
        path = tmp_path / filename
        _make_zip(
            path,
            [
                ("older.txt", b"old", dt_old),
                ("newer.bin", b"new", dt_new),
            ],
        )
        assert ta.detect_file_type(path) is ta.FileType.ZIP

        stats = ta.scan_path(path, ta.TouchConfig(rename_github_archives=False))
        assert stats.touched == 1
        assert abs(path.stat().st_mtime - expected_ts) < 2.0


def test_zip_skips_corrupt_member_timestamp_without_invalidating(
    tmp_path: Path,
) -> None:
    """Skip invalid per-member ZIP timestamps without marking the archive corrupt."""
    path = tmp_path / "partial_bad_date.zip"
    valid_dt = (2022, 6, 1, 12, 0, 0)
    expected_ts = datetime.datetime(*valid_dt).timestamp()

    with zipfile.ZipFile(path, "w") as zf:
        good_info = zipfile.ZipInfo("good.txt", date_time=valid_dt)
        zf.writestr(good_info, b"good")
        bad_info = zipfile.ZipInfo("bad.txt")
        bad_info.date_time = (1980, 0, 0, 0, 0, 0)
        zf.writestr(bad_info, b"bad")

    stats = ta.scan_path(path, ta.TouchConfig(rename_github_archives=False))
    assert stats.invalid_files == []
    assert stats.touched == 1
    assert abs(path.stat().st_mtime - expected_ts) < 2.0


@pytest.mark.parametrize(
    ("filename", "mode", "expected_type"),
    [
        ("sample.tar", "w:", ta.FileType.TAR),
        ("sample.tar.gz", "w:gz", ta.FileType.GZIP),
        ("sample.tar.bz2", "w:bz2", ta.FileType.BZIP2),
        ("sample.tar.xz", "w:xz", ta.FileType.XZ),
        ("renamed_tarball.dat", "w:xz", ta.FileType.XZ),
    ],
)
def test_tar_variants_detected_by_header(
    tmp_path: Path,
    filename: str,
    mode: str,
    expected_type: ta.FileType,
) -> None:
    """Detect uncompressed and compressed TAR variants from file headers."""
    target_ts = int(
        datetime.datetime(2022, 11, 5, 9, 15, 0, tzinfo=datetime.timezone.utc)
        .timestamp()
    )
    older_ts = target_ts - 86400
    path = tmp_path / filename
    _make_tar(path, mode, [("a.txt", b"a", older_ts), ("b.txt", b"b", target_ts)])

    assert ta.detect_file_type(path) is expected_type
    stats = ta.scan_path(path, ta.TouchConfig())
    assert stats.touched == 1
    assert abs(path.stat().st_mtime - target_ts) < 2.0


def test_tar_zstd_detected_by_header(tmp_path: Path) -> None:
    """Detect and touch Zstandard-compressed TAR archives."""
    target_ts = int(
        datetime.datetime(2023, 5, 10, 8, 0, 0, tzinfo=datetime.timezone.utc)
        .timestamp()
    )
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:") as tf:
        info = tarfile.TarInfo("hello.txt")
        payload = b"hello zstd"
        info.size = len(payload)
        info.mtime = target_ts
        tf.addfile(info, io.BytesIO(payload))

    path = tmp_path / "bundle.tar.zst"
    with zstd.open(path, "wb") as zf:
        zf.write(tar_buf.getvalue())

    assert ta.detect_file_type(path) is ta.FileType.ZSTD
    stats = ta.scan_path(path, ta.TouchConfig())
    assert stats.touched == 1
    assert abs(path.stat().st_mtime - target_ts) < 2.0


def test_standalone_gzip_uses_header_mtime(tmp_path: Path) -> None:
    """Use the 4-byte embedded GZIP header MTIME for standalone .gz files."""
    target_ts = int(
        datetime.datetime(2021, 9, 1, 16, 45, 0, tzinfo=datetime.timezone.utc)
        .timestamp()
    )
    path = tmp_path / "logfile.txt.gz"
    with path.open("wb") as raw_fh:
        with gzip.GzipFile(
            filename="logfile.txt",
            mode="wb",
            fileobj=raw_fh,
            mtime=target_ts,
        ) as gz:
            gz.write(b"some log data\n")

    assert ta.detect_file_type(path) is ta.FileType.GZIP
    stats = ta.scan_path(path, ta.TouchConfig())
    assert stats.touched == 1
    assert abs(path.stat().st_mtime - target_ts) < 2.0


def test_ruby_gem_metadata_fallback_in_memory(tmp_path: Path) -> None:
    """Extract Ruby gem dates from metadata.gz in memory when tar mtimes are 0."""
    meta_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=meta_buf, mode="wb") as gz:
        gz.write(
            b"--- !ruby/object:Gem::Specification\n"
            b"name: demo\n"
            b"date: 2020-04-12 00:00:00.000000000 Z\n"
        )

    path = tmp_path / "demo-1.0.gem"
    _make_tar(path, "w:", [("metadata.gz", meta_buf.getvalue(), 0)])

    assert ta.detect_file_type(path) is ta.FileType.TAR
    stats = ta.scan_path(path, ta.TouchConfig())
    expected_ts = datetime.datetime(
        2020, 4, 12, 0, 0, 0, tzinfo=datetime.timezone.utc
    ).timestamp()
    assert stats.touched == 1
    assert abs(path.stat().st_mtime - expected_ts) < 2.0


def test_7z_archive_detected_by_header(tmp_path: Path) -> None:
    """Detect and touch 7-Zip archives by magic header regardless of extension."""
    src_file = tmp_path / "payload.txt"
    src_file.write_text("hello 7z", encoding="utf-8")
    target_ts = datetime.datetime(
        2022, 8, 19, 13, 20, 0, tzinfo=datetime.timezone.utc
    ).timestamp()
    os.utime(src_file, (target_ts, target_ts))

    archive_path = tmp_path / "archive.not7z"
    with py7zr.SevenZipFile(archive_path, "w") as sz:
        sz.write(src_file, arcname="payload.txt")

    assert ta.detect_file_type(archive_path) is ta.FileType.SEVENZIP
    stats = ta.scan_path(archive_path, ta.TouchConfig())
    assert stats.touched == 1
    assert abs(archive_path.stat().st_mtime - target_ts) < 2.0


def test_pdf_metadata_and_header_detection(tmp_path: Path) -> None:
    """Detect extensionless PDFs by header and extract /ModDate."""
    pdf_path = tmp_path / "document_without_ext"
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata({"/ModDate": "D:20210514123045+00'00'"})
    with pdf_path.open("wb") as fh:
        writer.write(fh)

    assert ta.detect_file_type(pdf_path) is ta.FileType.PDF
    stats = ta.scan_path(pdf_path, ta.TouchConfig())
    expected_ts = datetime.datetime(
        2021, 5, 14, 12, 30, 45, tzinfo=datetime.timezone.utc
    ).timestamp()
    assert stats.touched == 1
    assert abs(pdf_path.stat().st_mtime - expected_ts) < 2.0


def test_transform_pdf_date_handles_missing_tz_minutes() -> None:
    """Parse PDF date strings with UTC and partial timezone offsets safely."""
    dt = ta.transform_pdf_date("D:20190321183444+07")
    assert dt is not None
    assert dt.year == 2019
    assert dt.utcoffset() == datetime.timedelta(hours=7)

    dt_utc = ta.transform_pdf_date("(D:20200102030405Z)")
    assert dt_utc is not None
    assert dt_utc.utcoffset() == datetime.timedelta(0)


def test_ioc_file_bytes_regex_and_header(tmp_path: Path) -> None:
    """Parse OpenIOC XML authored_date safely under Python 3 bytes handling."""
    ioc_path = tmp_path / "sample.ioc"
    ioc_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<ioc xmlns="http://schemas.mandiant.com/2010/ioc">\n'
        "  <authored_date>2021-02-18T11:22:33Z</authored_date>\n"
        "</ioc>\n",
        encoding="utf-8",
    )

    assert ta.detect_file_type(ioc_path) is ta.FileType.IOC
    stats = ta.scan_path(ioc_path, ta.TouchConfig())
    expected_ts = datetime.datetime(
        2021, 2, 18, 11, 22, 33, tzinfo=datetime.timezone.utc
    ).timestamp()
    assert stats.touched == 1
    assert abs(ioc_path.stat().st_mtime - expected_ts) < 2.0


def test_exif_jpeg_detected_by_header(tmp_path: Path) -> None:
    """Detect extensionless JPEG by header and extract EXIF DateTimeOriginal."""
    img_path = tmp_path / "photo_no_ext"
    img_path.write_bytes(_make_jpeg_with_exif_date("2022:04:09 15:25:35"))

    assert ta.detect_file_type(img_path) is ta.FileType.IMAGE_EXIF
    stats = ta.scan_path(img_path, ta.TouchConfig())
    expected_ts = datetime.datetime(2022, 4, 9, 15, 25, 35).timestamp()
    assert stats.touched == 1
    assert abs(img_path.stat().st_mtime - expected_ts) < 2.0


def test_iso_header_and_recursive_record_traversal(tmp_path: Path) -> None:
    """Detect ISO 9660 CD001 header and preserve nested subdirectory timestamps."""
    iso_path = tmp_path / "disc.bin"
    buf = bytearray(33000)
    buf[32769:32774] = b"CD001"
    iso_path.write_bytes(bytes(buf))
    assert ta.detect_file_type(iso_path) is ta.FileType.ISO

    nested_child = SimpleNamespace(
        datetime="2023-09-01T10:00:00Z", is_directory=False, children=[]
    )
    subdir = SimpleNamespace(
        datetime="2020-01-01T00:00:00Z", is_directory=True, children=[nested_child]
    )
    latest = ta._iso_latest_timestamp([subdir])
    expected = datetime.datetime(
        2023, 9, 1, 10, 0, 0, tzinfo=datetime.timezone.utc
    ).timestamp()
    assert latest == expected


def test_rar_header_detection_and_corrupt_archive_handling(tmp_path: Path) -> None:
    """Flag corrupt archives while leaving ordinary unrecognized files alone."""
    rar5_bad = tmp_path / "broken.rar"
    rar5_bad.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"truncated")
    assert ta.detect_file_type(rar5_bad) is ta.FileType.RAR

    bad_puf = tmp_path / "broken.puf"
    bad_puf.write_text("<html>404 Not Found</html>", encoding="utf-8")
    assert ta.detect_file_type(bad_puf) is None

    plain_txt = tmp_path / "notes.txt"
    plain_txt.write_text("just plain text", encoding="utf-8")

    stats = ta.scan_path(tmp_path, ta.TouchConfig(use_hachoir_fallback=False))
    assert rar5_bad in stats.invalid_files
    assert bad_puf in stats.invalid_files
    assert plain_txt not in stats.invalid_files


def test_empty_archive_deletion_and_dry_run(tmp_path: Path) -> None:
    """Delete 0-byte archives only when enabled and not in dry-run mode."""
    empty_bz2 = tmp_path / "empty.tar.bz2"
    empty_bz2.write_bytes(b"")
    empty_puf = tmp_path / "empty.puf"
    empty_puf.write_bytes(b"")

    stats_dry = ta.scan_path(
        tmp_path, ta.TouchConfig(dry_run=True, delete_empty_files=True)
    )
    assert stats_dry.deleted_empty == 2
    assert empty_bz2.exists() and empty_puf.exists()

    stats_real = ta.scan_path(
        tmp_path, ta.TouchConfig(dry_run=False, delete_empty_files=True)
    )
    assert stats_real.deleted_empty == 2
    assert not empty_bz2.exists() and not empty_puf.exists()


def test_github_archive_renaming_supports_main_and_master(tmp_path: Path) -> None:
    """Append YYYY_MM_DD to GitHub -main.zip branch archives."""
    dt = (2023, 12, 25, 10, 0, 0)
    main_zip = tmp_path / "myrepo-main.zip"
    _make_zip(main_zip, [("README.md", b"hi", dt)])

    stats = ta.scan_path(tmp_path, ta.TouchConfig(rename_github_archives=True))
    expected_renamed = tmp_path / "myrepo-main_2023_12_25.zip"
    assert stats.renamed == 1
    assert expected_renamed.exists()
    assert not main_zip.exists()


def test_cli_logging_flag_defaults_false_and_enables_file_logging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify -l/--logging defaults to False and creates a log file when passed."""
    monkeypatch.chdir(tmp_path)
    scan_dir = tmp_path / "archives"
    scan_dir.mkdir()
    zip_path = scan_dir / "sample.puf"
    _make_zip(zip_path, [("file.bin", b"data", (2022, 1, 15, 12, 0, 0))])
    orig_mtime = zip_path.stat().st_mtime

    # Default run: -l/--logging is False -> no file_errors.txt created
    assert ta.cli([str(scan_dir), "--dry-run"]) == 0
    assert zip_path.stat().st_mtime == orig_mtime
    assert not (tmp_path / ta.DEFAULT_LOG_FILENAME).exists()

    # With -l: creates default file_errors.txt
    assert ta.cli([str(scan_dir), "--dry-run", "-l"]) == 0
    default_log = tmp_path / ta.DEFAULT_LOG_FILENAME
    assert default_log.exists()
    assert "[dry-run] Would touch" in default_log.read_text(encoding="utf-8")

    # With --log-file: writes to specified path
    custom_log = tmp_path / "custom.log"
    assert ta.cli([str(scan_dir), "--dry-run", "--log-file", str(custom_log)]) == 0
    assert custom_log.exists()
    assert "[dry-run] Would touch" in custom_log.read_text(encoding="utf-8")

    # Missing target path returns exit code 1
    assert ta.cli([str(tmp_path / "does_not_exist")]) == 1
