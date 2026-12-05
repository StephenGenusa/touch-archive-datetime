"""Shared test helpers."""

from __future__ import annotations

import random
import time
from pathlib import Path

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import ArchiveHandler
from touch_archive.models import MULTI_PART_EXTENSIONS, ArchiveSource, FileType

OLD_TS = 981173106
NEW_TS = 1433664550

DATA_DIR = Path(__file__).parent / "data"
MAX_CALL_SECONDS = 2.0


def data_path(name: str) -> Path:
    """Return the path of a fixture in ``tests/data``."""
    return DATA_DIR / name


def write_file(tmp_path: Path, name: str, data: bytes) -> Path:
    """Write ``data`` to ``tmp_path / name`` and return the path."""
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _extension(name: str) -> str:
    lower = name.lower()
    for ext in MULTI_PART_EXTENSIONS:
        if lower.endswith(ext):
            return ext
    return Path(lower).suffix


def make_source(path: Path, file_type: FileType) -> ArchiveSource:
    """Build an ``ArchiveSource`` for a file on disk."""
    return ArchiveSource(
        path=path,
        ext=_extension(path.name),
        file_type=file_type,
        size=path.stat().st_size,
    )


def assert_robust(
    handler: ArchiveHandler,
    file_type: FileType,
    data: bytes,
    tmp_path: Path,
    *,
    name: str = "robust.bin",
) -> None:
    """Check a handler survives truncated and corrupted input.

    Every call must return ``float | None`` or raise ``CorruptArchiveError``,
    within two seconds.
    """
    cases: list[bytes] = [data]
    for i in range(64):
        cases.append(data[: len(data) * i // 64])
    rng = random.Random(0)
    for _ in range(64):
        mutated = bytearray(data)
        if mutated:
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        cases.append(bytes(mutated))
    path = tmp_path / name
    for case in cases:
        path.write_bytes(case)
        source = make_source(path, file_type)
        start = time.monotonic()
        try:
            result = handler.newest_timestamp(source)
        except CorruptArchiveError:
            result = None
        elapsed = time.monotonic() - start
        assert result is None or type(result) is float
        assert elapsed < MAX_CALL_SECONDS
