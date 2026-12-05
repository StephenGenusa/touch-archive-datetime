"""touch-archive: set file timestamps from dates stored inside archives."""

from touch_archive.detect import FileTypeDetector
from touch_archive.errors import CorruptArchiveError, TouchArchiveError
from touch_archive.handlers.base import (
    REGISTRY,
    ArchiveHandler,
    HandlerRegistry,
    StreamHandler,
)
from touch_archive.models import FileType, TouchConfig, TouchStats
from touch_archive.scanner import Scanner

__version__ = "3.0.0"

__all__ = [
    "REGISTRY",
    "ArchiveHandler",
    "CorruptArchiveError",
    "FileType",
    "FileTypeDetector",
    "HandlerRegistry",
    "Scanner",
    "StreamHandler",
    "TouchArchiveError",
    "TouchConfig",
    "TouchStats",
    "__version__",
]
