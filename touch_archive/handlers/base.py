"""Handler base classes and the format registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import BinaryIO, ClassVar, Protocol, TypeVar

from touch_archive.models import ArchiveSource, FileType


class ArchiveHandler(ABC):
    """Base class for format handlers.

    Handlers read headers only. They never touch ``TouchStats`` or the
    filesystem. Corrupt input raises ``CorruptArchiveError``; encrypted or
    unsupported input returns ``None``.

    Attributes:
        file_types: Formats this handler serves.
        hachoir_fallback: Whether a ``None`` result may fall back to hachoir.
    """

    file_types: ClassVar[frozenset[FileType]]
    hachoir_fallback: ClassVar[bool] = False

    @abstractmethod
    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member timestamp.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if none is available.
        """


class StreamHandler(ArchiveHandler):
    """Handler for stream compressors that can also read nested streams.

    Attributes:
        stream_priority: Dispatch order for nested streams; higher is tried
            first. Strong, structural matches (a TAR header) rank above loose
            text-prefix matches (a WARC version line).
    """

    stream_priority: ClassVar[int] = 0

    @abstractmethod
    def matches_stream(self, head: bytes) -> bool:
        """Return whether ``head`` looks like this format.

        Args:
            head: The first 512 bytes of the stream.
        """

    @abstractmethod
    def newest_from_stream(self, stream: BinaryIO) -> float | None:
        """Return the newest timestamp from an open stream.

        Args:
            stream: Binary stream positioned at the start of the data.
        """


class FallbackExtractor(Protocol):
    """Fallback timestamp extractor used when no handler succeeds."""

    def newest_timestamp(self, path: Path) -> float | None:
        """Return a timestamp for ``path``, or ``None``."""
        ...


H = TypeVar("H", bound=ArchiveHandler)


class HandlerRegistry:
    """Maps file types to handler instances.

    Attributes:
        fallback: Optional extractor for unrecognised files, set by media.py.
    """

    def __init__(self) -> None:
        """Create an empty registry."""
        self._by_type: dict[FileType, ArchiveHandler] = {}
        self._stream_handlers: list[StreamHandler] = []
        self.fallback: FallbackExtractor | None = None

    def register(self, handler_cls: type[H]) -> type[H]:
        """Register a handler class (usable as a decorator).

        Args:
            handler_cls: Handler class; one instance is created.

        Returns:
            The class unchanged.

        Raises:
            ValueError: If a file type is already registered.
        """
        for file_type in handler_cls.file_types:
            if file_type in self._by_type:
                raise ValueError(f"{file_type.name} already registered")
        instance = handler_cls()
        for file_type in handler_cls.file_types:
            self._by_type[file_type] = instance
        if isinstance(instance, StreamHandler):
            self._stream_handlers.append(instance)
            # Stable sort: equal priorities keep registration order.
            self._stream_handlers.sort(key=lambda h: h.stream_priority, reverse=True)
        return handler_cls

    def get(self, file_type: FileType) -> ArchiveHandler | None:
        """Return the handler for a file type, if any.

        Args:
            file_type: The detected format.
        """
        return self._by_type.get(file_type)

    def find_stream_handler(self, head: bytes) -> StreamHandler | None:
        """Return the highest-priority stream handler matching ``head``.

        Handlers are tried in descending ``stream_priority`` order, so the
        result does not depend on import order.

        Args:
            head: The first 512 bytes of a stream.
        """
        for handler in self._stream_handlers:
            if handler.matches_stream(head):
                return handler
        return None


REGISTRY: HandlerRegistry = HandlerRegistry()
