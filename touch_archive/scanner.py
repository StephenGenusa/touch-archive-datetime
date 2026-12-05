"""Directory scanning and per-file processing."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Protocol

import touch_archive.handlers  # noqa: F401  (registers the built-in handlers)
from touch_archive.actions import (
    FileToucher,
    GithubArchiveRenamer,
    InvalidArchiveCleaner,
)
from touch_archive.detect import FileTypeDetector, split_extension
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, HandlerRegistry
from touch_archive.models import (
    EMPTY_DELETABLE_EXTENSIONS,
    FLAGGABLE_EXTENSIONS,
    ArchiveSource,
    FileType,
    TouchConfig,
    TouchStats,
)

logger = logging.getLogger("touch_archive")


class Detector(Protocol):
    """Anything that can identify a file's type."""

    def detect(self, path: Path) -> FileType | None:
        """Return the detected type of ``path``, or ``None``."""
        ...


class Scanner:
    """Walks a file or directory tree and touches files to their internal date.

    Symlinks are never followed: linked files and directories inside the tree
    are skipped, and a symlink given as the scan target is not scanned.
    """

    def __init__(
        self,
        config: TouchConfig | None = None,
        *,
        registry: HandlerRegistry = REGISTRY,
        detector: Detector | None = None,
    ) -> None:
        """Create a scanner.

        Args:
            config: Scan configuration; defaults to ``TouchConfig()``.
            registry: Handler registry to dispatch on.
            detector: File-type detector; defaults to ``FileTypeDetector()``.
        """
        self._config = config or TouchConfig()
        self._registry = registry
        self._detector: Detector = detector or FileTypeDetector()

    def scan(self, target: Path) -> TouchStats:
        """Scan a file or directory and update timestamps.

        Args:
            target: File or directory to process.

        Returns:
            Statistics for the run.
        """
        stats = TouchStats()
        if target.is_symlink():
            logger.warning("Not scanning symlink %s", target)
            return stats
        if target.is_file():
            self._safe_process(target, stats)
        elif self._config.recursive:
            for root, _dirs, files in os.walk(target, onerror=self._walk_error):
                logger.info("Processing path %s", root)
                for name in files:
                    self._safe_process(Path(root) / name, stats)
        else:
            logger.info("Processing path %s", target)
            for entry in sorted(target.iterdir()):
                self._safe_process(entry, stats)
        InvalidArchiveCleaner(self._config).clean(stats.invalid_files)
        return stats

    @staticmethod
    def _walk_error(error: OSError) -> None:
        """Log a directory that ``os.walk`` could not list."""
        logger.warning("Unable to read directory %s: %s", error.filename, error)

    def _safe_process(self, path: Path, stats: TouchStats) -> None:
        """Process one entry, skipping non-files and logging failures."""
        try:
            if path.is_symlink():
                logger.debug("Skipping symlink %s", path)
                return
            if not path.is_file():
                return
            self.process_file(path, stats)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            logger.warning("Unexpected error processing %s: %s", path, exc)

    def process_file(self, path: Path, stats: TouchStats) -> None:
        """Detect a file's type, find its internal date and touch it.

        Args:
            path: File to inspect.
            stats: Run statistics updated in place.
        """
        config = self._config
        stats.processed += 1
        ext = split_extension(path.name)[1].lower()
        try:
            size = path.stat().st_size
        except OSError as exc:
            logger.warning("Unable to read %s: %s", path, exc)
            return

        if size == 0:
            self._handle_empty(path, ext, stats)
            return

        toucher = FileToucher(config, stats)
        try:
            file_type = self._detector.detect(path)
        except OSError as exc:
            logger.warning("Unable to read %s: %s", path, exc)
            return
        if file_type is None:
            if ext in FLAGGABLE_EXTENSIONS:
                logger.warning("%s: unrecognized or corrupt archive header", path)
                stats.record_invalid(path)
                return
            toucher.touch(path, self._fallback_time(path))
            return

        handler = self._registry.get(file_type)
        if handler is None:
            toucher.touch(path, self._fallback_time(path))
            return

        source = ArchiveSource(path=path, ext=ext, file_type=file_type, size=size)
        try:
            timestamp = handler.newest_timestamp(source)
        except CorruptArchiveError as exc:
            if ext in FLAGGABLE_EXTENSIONS:
                logger.warning("%s: corrupt archive (%s)", path, exc)
                stats.record_invalid(path)
            else:
                logger.debug("%s: corrupt structure ignored (%s)", path, exc)
            return
        except OSError as exc:
            logger.warning("Unable to read %s: %s", path, exc)
            return
        except Exception as exc:
            logger.warning("Failed to read %s: %s", path, exc)
            return

        if timestamp is None and handler.hachoir_fallback:
            timestamp = self._fallback_time(path)
        toucher.touch(path, timestamp)
        if (
            file_type is FileType.ZIP
            and ext == ".zip"
            and config.rename_github_archives
        ):
            GithubArchiveRenamer(config, stats).rename(path)

    def _fallback_time(self, path: Path) -> float | None:
        """Ask the fallback extractor for a timestamp, if enabled."""
        fallback = self._registry.fallback
        if fallback is None or not self._config.use_hachoir_fallback:
            return None
        try:
            return fallback.newest_timestamp(path)
        except OSError as exc:
            logger.warning("Unable to read %s: %s", path, exc)
            return None
        except Exception as exc:
            logger.debug("Fallback failed for %s: %s", path, exc)
            return None

    def _handle_empty(self, path: Path, ext: str, stats: TouchStats) -> None:
        """Delete (or count, in dry-run) an empty archive file if enabled.

        Only ``EMPTY_DELETABLE_EXTENSIONS`` qualify: extensions shared with
        non-archive files (``.a``, ``.pkg``, ``.arc``, ``.vhd`` ...) do not.
        """
        if ext not in EMPTY_DELETABLE_EXTENSIONS or not self._config.delete_empty_files:
            return
        if self._config.dry_run:
            logger.info("  [dry-run] Would delete empty archive: %s", path)
        else:
            try:
                path.unlink()
            except OSError as exc:
                logger.warning("  Failed to delete empty archive %s: %s", path, exc)
                return
            logger.info("  Empty archive file deleted: %s", path)
        stats.deleted_empty += 1
