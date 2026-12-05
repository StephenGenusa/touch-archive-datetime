"""File actions: touching, renaming GitHub archives and removing invalid ones."""

from __future__ import annotations

import logging
import os
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import ClassVar

from touch_archive.models import (
    MIN_VALID_TIMESTAMP,
    MTIME_TOLERANCE_SECONDS,
    TouchConfig,
    TouchStats,
)

logger = logging.getLogger("touch_archive")


def query_yes_no(question: str, default: str | None = "yes") -> bool:
    """Prompt the user with a yes/no question and return their choice.

    Args:
        question: Prompt text displayed to the user.
        default: Presumed answer if the user presses Enter without input.
            Must be ``"yes"``, ``"no"``, or ``None``.

    Returns:
        ``True`` for yes, ``False`` for no.

    Raises:
        ValueError: If ``default`` is not ``"yes"``, ``"no"``, or ``None``.
    """
    valid: dict[str, bool] = {
        "yes": True,
        "y": True,
        "ye": True,
        "no": False,
        "n": False,
    }
    if default is None:
        prompt = " [y/n] "
    elif default == "yes":
        prompt = " [Y/n] "
    elif default == "no":
        prompt = " [y/N] "
    else:
        raise ValueError(f"invalid default answer: {default!r}")

    while True:
        try:
            choice = input(question + prompt).strip().lower()
        except EOFError:
            return valid[default] if default is not None else False
        if default is not None and choice == "":
            return valid[default]
        if choice in valid:
            return valid[choice]
        sys.stdout.write("Please respond with 'yes' or 'no' (or 'y' or 'n').\n")


class FileToucher:
    """Sets file timestamps and records the outcome in ``TouchStats``."""

    def __init__(self, config: TouchConfig, stats: TouchStats) -> None:
        """Create a toucher.

        Args:
            config: Active scan configuration.
            stats: Run statistics updated in place.
        """
        self._config = config
        self._stats = stats

    def touch(self, path: Path, timestamp: float | None) -> bool:
        """Update a file's access and modification times if valid and changed.

        Args:
            path: Target file.
            timestamp: Desired POSIX timestamp, or ``None`` to do nothing.

        Returns:
            ``True`` if the file was (or in dry-run mode would be) touched.
        """
        if timestamp is None:
            return False
        try:
            current = path.stat().st_mtime
        except OSError as exc:
            logger.warning("Failed to stat %s: %s", path, exc)
            return False
        if abs(current - timestamp) < MTIME_TOLERANCE_SECONDS:
            return False
        if not MIN_VALID_TIMESTAMP < timestamp <= time.time():
            logger.debug("  Skipped (out-of-range timestamp %.0f) %s", timestamp, path)
            self._stats.skipped += 1
            return False
        if self._config.dry_run:
            logger.info("  [dry-run] Would touch %s", path)
            self._stats.touched += 1
            return True
        try:
            if os.utime in os.supports_follow_symlinks:
                os.utime(path, (timestamp, timestamp), follow_symlinks=False)
            else:
                os.utime(path, (timestamp, timestamp))
        except OSError as exc:
            logger.warning("  Failed to touch %s: %s", path, exc)
            return False
        logger.info("  Touched  %s", path)
        self._stats.touched += 1
        return True


class GithubArchiveRenamer:
    """Appends ``_YYYY_MM_DD`` to GitHub branch download archives."""

    SUFFIXES: ClassVar[tuple[str, ...]] = (
        "-main.zip",
        "-master.zip",
        "-develop.zip",
        "-devel.zip",
        "-gh-pages.zip",
    )

    def __init__(self, config: TouchConfig, stats: TouchStats) -> None:
        """Create a renamer.

        Args:
            config: Active scan configuration.
            stats: Run statistics updated when a rename occurs.
        """
        self._config = config
        self._stats = stats

    def rename(self, path: Path) -> Path:
        """Rename a GitHub branch ZIP to include its (touched) mtime date.

        Args:
            path: Path to a ZIP file already touched with its archive mtime.

        Returns:
            The new path if renamed, otherwise ``path``.
        """
        if not path.name.lower().endswith(self.SUFFIXES):
            return path
        try:
            mtime = time.localtime(path.stat().st_mtime)
        except OSError:
            return path
        stamp = time.strftime("%Y_%m_%d", mtime)
        if stamp in path.name:
            return path
        new_path = path.with_name(f"{path.stem}_{stamp}{path.suffix}")
        if new_path.exists():
            return path
        if self._config.dry_run:
            logger.info("  [dry-run] Would rename %s -> %s", path, new_path)
        else:
            try:
                path.rename(new_path)
            except OSError as exc:
                logger.warning("  Failed to rename %s: %s", path, exc)
                return path
            logger.info("  Archive renamed %s", new_path)
        self._stats.renamed += 1
        return new_path


class InvalidArchiveCleaner:
    """Optionally trashes or deletes files flagged as invalid archives."""

    def __init__(
        self,
        config: TouchConfig,
        *,
        confirm: Callable[[str, str], bool] = query_yes_no,
    ) -> None:
        """Create a cleaner.

        Args:
            config: Active scan configuration.
            confirm: Callable ``(question, default) -> bool`` used to prompt.
        """
        self._config = config
        self._confirm = confirm

    def clean(self, invalid_files: Sequence[Path]) -> None:
        """Delete invalid archives after optional confirmation.

        Args:
            invalid_files: Paths flagged as corrupt archives.
        """
        config = self._config
        if not config.delete_invalid_archives or not invalid_files:
            return
        if config.dry_run:
            for path in invalid_files:
                logger.info("  [dry-run] Invalid archive detected: %s", path)
            return

        banner = "*" * 80
        sys.stdout.write(
            f"\n{banner}\n"
            "* WARNING: THE FOLLOWING INVALID ARCHIVES CAN BE DELETED:\n"
            f"{banner}"
        )
        for path in invalid_files:
            sys.stdout.write(f"\n*   {path}")
        sys.stdout.write(f"\n{banner}\n")

        if config.interactive and not self._confirm(
            f"DELETE ALL {len(invalid_files)} (APPARENTLY) INVALID FILES?", "no"
        ):
            logger.info("No file deletion has occurred.")
            return

        trash = self._load_trash() if config.use_trash else None
        use_trash = False
        if trash is not None:
            use_trash = (
                self._confirm("Send to trash instead of permanent delete?", "yes")
                if config.interactive
                else True
            )
        for path in invalid_files:
            try:
                if use_trash and trash is not None:
                    logger.info("Sending to Trash: %s", path)
                    trash(str(path))
                else:
                    logger.info("DELETING: %s", path)
                    path.unlink()
            except OSError as exc:
                logger.warning("Failed to remove %s: %s", path, exc)

    @staticmethod
    def _load_trash() -> Callable[[str], None] | None:
        """Return ``send2trash.send2trash`` if importable, else ``None``.

        The import is a plain ``import`` statement, not ``importlib``, so that
        PyInstaller sees and bundles ``send2trash``; a frozen binary without
        it would delete permanently instead of trashing.
        """
        try:
            import send2trash
        except ImportError:
            return None
        trash: Callable[[str], None] = send2trash.send2trash
        return trash
