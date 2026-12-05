"""Format handlers. Importing this package registers every handler."""

from touch_archive.handlers import (  # noqa: F401
    disk_images,
    legacy,
    media,
    modern,
    packages,
    tar_family,
    zip_family,
)
