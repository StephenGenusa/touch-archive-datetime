from touch_archive.models import (
    EMPTY_DELETABLE_EXTENSIONS,
    FLAGGABLE_EXTENSIONS,
    MULTI_PART_EXTENSIONS,
)


def test_multi_part_sorted_longest_first() -> None:
    lengths = [len(e) for e in MULTI_PART_EXTENSIONS]
    assert lengths == sorted(lengths, reverse=True)


def test_extension_set_relations() -> None:
    assert FLAGGABLE_EXTENSIONS <= EMPTY_DELETABLE_EXTENSIONS
    assert ".pkg.tar.bz2" in FLAGGABLE_EXTENSIONS
    assert ".exe" not in EMPTY_DELETABLE_EXTENSIONS
