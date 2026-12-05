from touch_archive.models import (
    FLAGGABLE_EXTENSIONS,
    KNOWN_ARCHIVE_EXTENSIONS,
    MULTI_PART_EXTENSIONS,
)


def test_multi_part_sorted_longest_first() -> None:
    lengths = [len(e) for e in MULTI_PART_EXTENSIONS]
    assert lengths == sorted(lengths, reverse=True)


def test_extension_set_relations() -> None:
    assert FLAGGABLE_EXTENSIONS <= KNOWN_ARCHIVE_EXTENSIONS
    assert ".pkg.tar.bz2" in FLAGGABLE_EXTENSIONS
    assert ".exe" not in KNOWN_ARCHIVE_EXTENSIONS
