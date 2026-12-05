"""XML parsing that refuses document type declarations."""

from __future__ import annotations

from xml.etree import ElementTree

from touch_archive.errors import CorruptArchiveError


class _NoDoctypeBuilder(ElementTree.TreeBuilder):
    """Tree builder whose ``doctype`` hook rejects any DTD."""

    def doctype(self, name: str, pubid: str, system: str) -> None:
        """Refuse the document type declaration.

        Raises:
            ValueError: Always.
        """
        raise ValueError("document type declarations are not allowed")


def parse_xml(data: bytes | bytearray) -> ElementTree.Element:
    """Parse XML, rejecting any document type declaration.

    The check is made by the parser itself, so it holds for every encoding
    expat supports and happens before any entity can be expanded.

    Args:
        data: The XML document bytes.

    Returns:
        The root element.

    Raises:
        CorruptArchiveError: If the XML is malformed, uses an unknown
            encoding, or contains a DOCTYPE.
    """
    parser = ElementTree.XMLParser(target=_NoDoctypeBuilder())
    try:
        parser.feed(data)
        root = parser.close()
    except (ElementTree.ParseError, LookupError, ValueError) as exc:
        raise CorruptArchiveError(f"bad or unsafe XML: {exc}") from exc
    if not isinstance(root, ElementTree.Element):
        raise CorruptArchiveError("XML has no root element")
    return root
