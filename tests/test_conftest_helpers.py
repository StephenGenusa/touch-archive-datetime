"""Prove ``assert_robust`` accepts and rejects the right handler behaviour.

A return value must be exactly ``float | None``; an ``int`` is rejected.
"""

import pytest
from conftest import assert_robust

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import ArchiveHandler
from touch_archive.models import ArchiveSource, FileType


class Stub(ArchiveHandler):
    file_types = frozenset({FileType.ZIP})

    def __init__(self, behaviour: str) -> None:
        self.behaviour = behaviour
        self.exts: set[str] = set()

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        self.exts.add(source.ext)
        if self.behaviour == "none":
            return None
        if self.behaviour == "float":
            return 1.0
        if self.behaviour == "corrupt":
            raise CorruptArchiveError("bad")
        if self.behaviour == "int":
            return 5  # type: ignore[return-value]
        raise ValueError("boom")


DATA = bytes(range(200))


@pytest.mark.parametrize("behaviour", ["none", "float", "corrupt"])
def test_accepts(behaviour: str, tmp_path) -> None:
    assert_robust(Stub(behaviour), FileType.ZIP, DATA, tmp_path)


@pytest.mark.parametrize("behaviour", ["int", "value_error"])
def test_rejects(behaviour: str, tmp_path) -> None:
    with pytest.raises((AssertionError, ValueError)):
        assert_robust(Stub(behaviour), FileType.ZIP, DATA, tmp_path)


def test_int_is_assertion_error(tmp_path) -> None:
    with pytest.raises(AssertionError):
        assert_robust(Stub("int"), FileType.ZIP, DATA, tmp_path)


def test_name_controls_extension(tmp_path) -> None:
    stub = Stub("none")
    assert_robust(stub, FileType.ZIP, DATA, tmp_path, name="x.tar.gz")
    assert stub.exts == {".tar.gz"}


def test_full_length_case_included(tmp_path) -> None:
    seen: list[bytes] = []

    class Sizer(Stub):
        def newest_timestamp(self, source: ArchiveSource) -> float | None:
            seen.append(source.path.read_bytes())
            return None

    assert_robust(Sizer("none"), FileType.ZIP, DATA, tmp_path)
    assert DATA in seen
