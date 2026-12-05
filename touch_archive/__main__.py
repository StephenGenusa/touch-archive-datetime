"""Entry point for ``python -m touch_archive``."""

if __name__ == "__main__":
    from touch_archive.cli import main  # type: ignore[import-not-found]

    raise SystemExit(main())
