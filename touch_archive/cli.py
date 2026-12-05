"""Command-line interface for touch-archive."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from touch_archive.models import DEFAULT_LOG_FILENAME, TouchConfig
from touch_archive.scanner import Scanner

logger = logging.getLogger("touch_archive")


def configure_logging(
    *,
    enable_file_logging: bool = False,
    log_file: Path | None = None,
    verbose: bool = False,
    quiet: bool = False,
) -> None:
    """Configure console logging and optional file logging.

    Args:
        enable_file_logging: Whether to write logs to a file on disk.
            Defaults to ``False``.
        log_file: Custom log file path. When provided, implies file logging
            is enabled; defaults to :data:`DEFAULT_LOG_FILENAME` when
            ``enable_file_logging`` is ``True``.
        verbose: Enable ``DEBUG`` level output.
        quiet: Restrict output to ``WARNING`` and above.
    """
    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if enable_file_logging or log_file is not None:
        target_log = log_file if log_file is not None else Path(DEFAULT_LOG_FILENAME)
        handlers.append(logging.FileHandler(target_log, encoding="utf-8"))

    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=handlers,
        force=True,
    )
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    logging.getLogger("exifread").setLevel(logging.ERROR)


def build_parser() -> argparse.ArgumentParser:
    """Build and return the CLI argument parser.

    Returns:
        Configured :class:`argparse.ArgumentParser` instance.
    """
    parser = argparse.ArgumentParser(
        prog="touch-archive",
        description=(
            "Set archive, document, and media file timestamps to the newest "
            "internal file or metadata date using file-header detection."
        ),
    )
    parser.add_argument("path", type=Path, help="File or directory path to process.")
    parser.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview changes without modifying, renaming, or deleting files.",
    )
    parser.add_argument(
        "-l",
        "--logging",
        action="store_true",
        default=False,
        help=(
            "Enable writing log output to a file "
            f"(default: False; writes to {DEFAULT_LOG_FILENAME} unless "
            "--log-file is specified)."
        ),
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Write log output to a specific file path (implies --logging).",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        default=False,
        help="Process only files in the top-level directory.",
    )
    parser.add_argument(
        "--delete-empty",
        action="store_true",
        default=False,
        help="Delete 0-byte files with a flaggable archive extension, .iso or .dmg.",
    )
    parser.add_argument(
        "--delete-invalid",
        action="store_true",
        default=False,
        help="Prompt to trash or delete files detected as corrupt archives.",
    )
    parser.add_argument(
        "--no-trash",
        action="store_true",
        default=False,
        help="Permanently delete instead of using send2trash with --delete-invalid.",
    )
    parser.add_argument(
        "--no-rename-github",
        action="store_true",
        default=False,
        help=(
            "Do not append dates to GitHub branch download archives "
            "(-main.zip, -master.zip, -develop.zip, -devel.zip, -gh-pages.zip)."
        ),
    )
    parser.add_argument(
        "--no-hachoir",
        action="store_true",
        default=False,
        help="Disable hachoir metadata fallback for unrecognized file types.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=False,
        help="Enable debug logging.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        help="Only output warnings and errors.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the ``touch-archive`` command-line interface.

    Args:
        argv: Optional argument sequence; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code (``0`` on success, ``1`` if the target path does not
        exist).
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(
        enable_file_logging=args.logging,
        log_file=args.log_file,
        verbose=args.verbose,
        quiet=args.quiet,
    )

    if not args.path.exists():
        logger.error("Starting path %s not found", args.path)
        return 1

    config = TouchConfig(
        dry_run=args.dry_run,
        delete_empty_files=args.delete_empty,
        delete_invalid_archives=args.delete_invalid,
        use_trash=not args.no_trash,
        rename_github_archives=not args.no_rename_github,
        recursive=not args.no_recursive,
        use_hachoir_fallback=not args.no_hachoir,
        interactive=True,
    )

    stats = Scanner(config).scan(args.path)
    logger.info(
        "\nArchive Re-Touch complete: %d processed, %d touched, %d renamed, "
        "%d invalid.",
        stats.processed,
        stats.touched,
        stats.renamed,
        len(stats.invalid_files),
    )
    return 0
