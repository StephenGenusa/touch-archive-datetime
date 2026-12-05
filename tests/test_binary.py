import io

import pytest

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.models import MAX_HEADER_ALLOC_BYTES


def reader(data: bytes) -> BinaryReader:
    return BinaryReader(io.BytesIO(data), len(data))


def test_read_exact_past_end_raises() -> None:
    with pytest.raises(CorruptArchiveError):
        reader(b"abc").read_exact(4)


def test_read_exact_over_cap_raises_without_reading() -> None:
    stream = io.BytesIO(b"abc")
    with pytest.raises(CorruptArchiveError):
        BinaryReader(stream, 3).read_exact(MAX_HEADER_ALLOC_BYTES + 1)
    assert stream.tell() == 0


def test_seek_out_of_range_raises() -> None:
    r = reader(b"abcd")
    with pytest.raises(CorruptArchiveError):
        r.seek(-1)
    with pytest.raises(CorruptArchiveError):
        r.seek(r.size + 1)
    r.seek(4)
    assert r.tell() == 4


def test_advance_to_requires_forward_progress_within_size() -> None:
    r = reader(b"abcd")
    with pytest.raises(CorruptArchiveError):
        r.advance_to(5, current=5)
    with pytest.raises(CorruptArchiveError):
        r.advance_to(r.size + 1, current=0)
    r.advance_to(3, current=1)
    assert r.tell() == 3


def test_unpack() -> None:
    assert reader(b"\x01\x00\x02\x00\x00\x00").unpack("<HI") == (1, 2)


def test_skip() -> None:
    r = reader(b"abcd")
    r.skip(3)
    assert r.tell() == 3
    with pytest.raises(CorruptArchiveError):
        r.skip(2)


def test_read_cstring() -> None:
    assert reader(b"abc\x00def").read_cstring() == b"abc"
    with pytest.raises(CorruptArchiveError):
        reader(b"abcdef").read_cstring(max_length=4)


def test_open(tmp_path) -> None:
    path = tmp_path / "f.bin"
    path.write_bytes(b"xyz")
    with BinaryReader.open(path) as r:
        assert r.size == 3
        assert r.read_exact(3) == b"xyz"


def test_read_exact_negative_or_beyond_remaining_raises() -> None:
    stream = io.BytesIO(b"abcd")
    r = BinaryReader(stream, 4)
    r.seek(1)
    with pytest.raises(CorruptArchiveError):
        r.read_exact(-1)
    with pytest.raises(CorruptArchiveError):
        r.read_exact(4)
    assert stream.tell() == 1


def test_skip_negative_raises() -> None:
    r = reader(b"abcd")
    r.seek(2)
    with pytest.raises(CorruptArchiveError):
        r.skip(-1)


def test_read_cstring_clamped_to_remaining() -> None:
    r = reader(b"abc")
    with pytest.raises(CorruptArchiveError):
        r.read_cstring(max_length=10**12)
