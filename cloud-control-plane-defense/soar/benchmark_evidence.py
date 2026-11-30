"""Secure, atomic persistence for benchmark evidence."""

import json
import os
import tempfile
from pathlib import Path


def write_json_atomic(destination, payload):
    """Write JSON atomically, with restrictive permissions (0600)."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_path = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=str(destination.parent),
    )

    try:
        os.fchmod(fd, 0o600)

        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, destination)

        # Persist the directory entry where supported.
        directory_fd = os.open(
            destination.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    finally:
        if fd is not None:
            os.close(fd)

        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
