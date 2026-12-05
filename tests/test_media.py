"""Tests for the PDF, EXIF, OpenIOC and hachoir handlers."""

from __future__ import annotations

import io
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Self

import pypdf
import pytest
from conftest import NEW_TS, OLD_TS, assert_robust, make_source, write_file

from touch_archive.handlers import media
from touch_archive.handlers.base import REGISTRY
from touch_archive.handlers.media import (
    ExifImageHandler,
    HachoirExtractor,
    IocHandler,
    PdfHandler,
    parse_exif_datetime,
    parse_pdf_date,
)
from touch_archive.models import FileType


def build_pdf(metadata: dict[str, str]) -> bytes:
    """Build a one-page PDF carrying the given Info dictionary entries."""
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata(metadata)
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def make_jpeg_with_exif_date(date_ascii: str) -> bytes:
    """Build a minimal JPEG containing an EXIF ``DateTimeOriginal`` tag."""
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
    tiff = b"II" + struct.pack("<HI", 42, 8) + ifd0 + exif_ifd + date_bytes
    payload = b"Exif\x00\x00" + tiff
    segment = b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload
    return b"\xff\xd8" + segment + b"\xff\xd9"


def utc(*args: int) -> float:
    """Return the POSIX timestamp of a UTC moment."""
    return datetime(*args, tzinfo=UTC).timestamp()


def test_registered() -> None:
    assert isinstance(REGISTRY.get(FileType.PDF), PdfHandler)
    assert isinstance(REGISTRY.get(FileType.IMAGE_EXIF), ExifImageHandler)
    assert isinstance(REGISTRY.get(FileType.IOC), IocHandler)
    assert ExifImageHandler.hachoir_fallback is True
    assert isinstance(REGISTRY.fallback, HachoirExtractor)


def test_parse_pdf_date_partial_timezone() -> None:
    parsed = parse_pdf_date("D:20190321183444+07")
    assert parsed is not None
    assert parsed.year == 2019
    assert parsed.utcoffset() == timedelta(hours=7)
    utc_parsed = parse_pdf_date("(D:20200102030405Z)")
    assert utc_parsed is not None
    assert utc_parsed.utcoffset() == timedelta(0)
    assert parse_pdf_date("garbage") is None
    assert parse_pdf_date("D:20191341000000") is None


def test_parse_exif_datetime() -> None:
    assert parse_exif_datetime("2022:04:09 15:25:35", "+02:00") == utc(
        2022, 4, 9, 13, 25, 35
    )
    assert parse_exif_datetime("0000:00:00 00:00:00") is None
    assert parse_exif_datetime("nonsense") is None


def test_pdf_mod_date(tmp_path: Path) -> None:
    path = write_file(
        tmp_path, "a.pdf", build_pdf({"/ModDate": "D:20210514123045+00'00'"})
    )
    result = PdfHandler().newest_timestamp(make_source(path, FileType.PDF))
    assert result == utc(2021, 5, 14, 12, 30, 45)


def test_pdf_creation_date(tmp_path: Path) -> None:
    path = write_file(
        tmp_path, "a.pdf", build_pdf({"/CreationDate": "D:20150607080910Z"})
    )
    assert PdfHandler().newest_timestamp(make_source(path, FileType.PDF)) == NEW_TS


_XMP = """<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/">
   <xmp:ModifyDate>2015-06-07T08:09:10Z</xmp:ModifyDate>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""


def test_pdf_xmp_modify_date(tmp_path: Path) -> None:
    """With no Info dates, the XMP ``xmp:ModifyDate`` is used."""
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.xmp_metadata = _XMP.encode()
    buffer = io.BytesIO()
    writer.write(buffer)
    path = write_file(tmp_path, "x.pdf", buffer.getvalue())
    assert PdfHandler().newest_timestamp(make_source(path, FileType.PDF)) == NEW_TS


def test_pdf_garbage_is_not_corrupt(tmp_path: Path) -> None:
    path = write_file(tmp_path, "a.pdf", b"%PDF-1.4\nnot really a pdf")
    assert PdfHandler().newest_timestamp(make_source(path, FileType.PDF)) is None


def test_pdf_robust(tmp_path: Path) -> None:
    data = build_pdf({"/ModDate": "D:20010203040506Z"})
    assert_robust(PdfHandler(), FileType.PDF, data, tmp_path, name="r.pdf")


def test_exif_jpeg(tmp_path: Path) -> None:
    path = write_file(
        tmp_path, "p.jpg", make_jpeg_with_exif_date("2022:04:09 15:25:35")
    )
    result = ExifImageHandler().newest_timestamp(make_source(path, FileType.IMAGE_EXIF))
    assert result == datetime(2022, 4, 9, 15, 25, 35).timestamp()


def test_exif_without_date_is_none(tmp_path: Path) -> None:
    path = write_file(tmp_path, "p.jpg", b"\xff\xd8\xff\xd9")
    handler = ExifImageHandler()
    assert handler.newest_timestamp(make_source(path, FileType.IMAGE_EXIF)) is None


def test_exif_robust(tmp_path: Path) -> None:
    data = make_jpeg_with_exif_date("2015:06:07 08:09:10")
    assert_robust(ExifImageHandler(), FileType.IMAGE_EXIF, data, tmp_path)


def test_ioc_authored_date(tmp_path: Path) -> None:
    xml = (
        '<?xml version="1.0"?>\n<ioc xmlns="http://schemas.mandiant.com/2010/ioc">\n'
        "<authored_date>2021-02-18T11:22:33Z</authored_date>\n</ioc>\n"
    )
    path = write_file(tmp_path, "s.ioc", xml.encode())
    result = IocHandler().newest_timestamp(make_source(path, FileType.IOC))
    assert result == utc(2021, 2, 18, 11, 22, 33)


def test_ioc_last_modified_wins_when_newer(tmp_path: Path) -> None:
    xml = (
        '<ioc last-modified="2015-06-07T08:09:10Z">'
        "<authored_date>2001-02-03T04:05:06Z</authored_date></ioc>"
    )
    path = write_file(tmp_path, "s.ioc", xml.encode())
    result = IocHandler().newest_timestamp(make_source(path, FileType.IOC))
    assert result == NEW_TS


def test_ioc_without_dates(tmp_path: Path) -> None:
    path = write_file(tmp_path, "s.ioc", b"<ioc></ioc>")
    assert IocHandler().newest_timestamp(make_source(path, FileType.IOC)) is None


def test_ioc_robust(tmp_path: Path) -> None:
    data = (
        b'<ioc last-modified="2015-06-07T08:09:10Z">'
        b"<authored_date>2001-02-03</authored_date></ioc>"
    )
    assert_robust(IocHandler(), FileType.IOC, data, tmp_path, name="r.ioc")


class StubMetadata:
    """Stub hachoir metadata with optional root dates and groups."""

    def __init__(
        self,
        values: dict[str, datetime] | None = None,
        groups: list[StubMetadata] | None = None,
    ) -> None:
        self.values = values or {}
        self._groups = groups

    def has(self, name: str) -> bool:
        return name in self.values

    def get(self, name: str) -> datetime:
        return self.values[name]

    def iterGroups(self) -> list[StubMetadata]:  # noqa: N802
        assert self._groups is not None
        return self._groups


class StubParser:
    """Stub hachoir parser recording that it was closed."""

    def __init__(self) -> None:
        self.closed = False

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.closed = True


def run_extractor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, metadata: StubMetadata | None
) -> tuple[float | None, StubParser]:
    parser = StubParser()
    monkeypatch.setattr(media, "createParser", lambda _name: parser)
    monkeypatch.setattr(media, "extractMetadata", lambda _p: metadata)
    monkeypatch.setattr(media, "MultipleMetadata", StubMetadata)
    path = write_file(tmp_path, "x.bin", b"data")
    return HachoirExtractor().newest_timestamp(path), parser


def local(ts: int) -> datetime:
    return datetime.fromtimestamp(ts)


def test_hachoir_group_dates_newest_wins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    groups = [
        StubMetadata({"last_modification": local(OLD_TS)}),
        StubMetadata({"creation_date": local(NEW_TS)}),
    ]
    result, parser = run_extractor(monkeypatch, tmp_path, StubMetadata(groups=groups))
    assert result == float(NEW_TS)
    assert parser.closed


def test_hachoir_root_date_wins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = StubMetadata(
        {"last_modification": local(OLD_TS)},
        groups=[StubMetadata({"last_modification": local(NEW_TS)})],
    )
    result, parser = run_extractor(monkeypatch, tmp_path, root)
    assert result == float(OLD_TS)
    assert parser.closed


def test_hachoir_creation_date_fallback_at_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = StubMetadata({"creation_date": local(NEW_TS)}, groups=[])
    result, _ = run_extractor(monkeypatch, tmp_path, root)
    assert result == float(NEW_TS)


def test_hachoir_no_metadata_closes_parser(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result, parser = run_extractor(monkeypatch, tmp_path, None)
    assert result is None
    assert parser.closed


def test_hachoir_unknown_format_is_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(media, "createParser", lambda _name: None)
    path = write_file(tmp_path, "x.bin", b"data")
    assert HachoirExtractor().newest_timestamp(path) is None


def test_hachoir_parse_error_is_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(_parser: object) -> None:
        raise ValueError("bad")

    monkeypatch.setattr(media, "createParser", lambda _name: StubParser())
    monkeypatch.setattr(media, "extractMetadata", boom)
    path = write_file(tmp_path, "x.bin", b"data")
    assert HachoirExtractor().newest_timestamp(path) is None


def test_hachoir_empty_file_is_none(tmp_path: Path) -> None:
    path = write_file(tmp_path, "empty.bin", b"")
    assert HachoirExtractor().newest_timestamp(path) is None
