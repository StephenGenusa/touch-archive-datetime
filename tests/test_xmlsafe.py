"""Tests for the DTD-rejecting XML parser."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from touch_archive.errors import CorruptArchiveError
from touch_archive.xmlsafe import parse_xml

LAUGHS = (
    '<?xml version="1.0"?><!DOCTYPE lolz ['
    '<!ENTITY a "aaaaaaaaaa">'
    '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
    '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">'
    '<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">'
    '<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">'
    '<!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">'
    '<!ENTITY g "&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;">'
    '<!ENTITY h "&g;&g;&g;&g;&g;&g;&g;&g;&g;&g;">'
    "]><lolz>&h;</lolz>"
)


def test_plain_utf8_parses() -> None:
    root = parse_xml(b"<a><b>1</b></a>")
    assert root.tag == "a"
    assert root.findtext("b") == "1"


def test_utf16_without_doctype_parses() -> None:
    root = parse_xml("<a><b>1</b></a>".encode("utf-16"))
    assert root.findtext("b") == "1"


@pytest.mark.parametrize(
    "data",
    [
        LAUGHS.encode("utf-8"),
        LAUGHS.encode("utf-16"),
        LAUGHS.replace('"1.0"', '"1.0" encoding="UTF-16LE"').encode("utf-16-le"),
        LAUGHS.replace('"1.0"', '"1.0" encoding="ISO-8859-1"').encode("latin-1"),
        b"<!DOCTYPE a><a/>",
    ],
)
def test_doctype_rejected_before_expansion(data: bytes) -> None:
    tracemalloc.start()
    start = time.monotonic()
    try:
        with pytest.raises(CorruptArchiveError):
            parse_xml(data)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert time.monotonic() - start < 1.0
    assert peak < 10 * 1024 * 1024


@pytest.mark.parametrize(
    "data",
    [b"<a><b></a>", b"", b"not xml", b'<?xml version="1.0" encoding="bogus-enc"?><a/>'],
)
def test_malformed_xml_is_corrupt(data: bytes) -> None:
    with pytest.raises(CorruptArchiveError):
        parse_xml(data)
