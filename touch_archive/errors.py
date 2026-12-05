"""Exception types raised by touch-archive handlers."""


class TouchArchiveError(Exception):
    """Base class for all touch-archive errors."""


class CorruptArchiveError(TouchArchiveError):
    """Raised when an archive structure is unreadable or truncated."""
