"""Private, durable Phase 4 dry-run approval storage."""

import hashlib
import hmac
import json
import os
import re
import stat

from pathlib import Path

from soar.cloud_soar_responder import ResponderError
from soar.execution_ledger import canonical_json


MAX_APPROVAL_BYTES = 65536


class ApprovalStore:

    def __init__(self, path):
        self.path = Path(path).absolute()

    def _open_directory(self):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

        try:
            fd = os.open(self.path.parent, flags)
        except OSError as exc:
            raise ResponderError(
                "approval_directory_unavailable"
            ) from exc

        try:
            info = os.fstat(fd)

            if (
                info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise ResponderError(
                    "approval_directory_permissions_invalid"
                )

            return fd

        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _validate_file(fd):
        info = os.fstat(fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ResponderError(
                "approval_file_security_invalid"
            )

        if not 0 < info.st_size <= MAX_APPROVAL_BYTES:
            raise ResponderError(
                "approval_file_size_invalid"
            )

    def save(self, approval):
        """Create a new record without replacing an existing one."""

        if not isinstance(approval, dict):
            raise ResponderError("approval_record_invalid")

        try:
            payload = canonical_json(approval).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ResponderError(
                "approval_serialization_failed"
            ) from exc

        if not 0 < len(payload) <= MAX_APPROVAL_BYTES:
            raise ResponderError("approval_file_size_invalid")

        directory_fd = self._open_directory()

        try:
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
            )

            fd = os.open(
                self.path.name,
                flags,
                0o600,
                dir_fd=directory_fd,
            )

            with os.fdopen(fd, "wb") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
                self._validate_file(handle.fileno())

            os.fsync(directory_fd)

        except FileExistsError as exc:
            raise ResponderError(
                "approval_already_exists"
            ) from exc

        except OSError as exc:
            raise ResponderError(
                "approval_persistence_failed"
            ) from exc

        finally:
            os.close(directory_fd)

        return hashlib.sha256(payload).hexdigest()

    def load(self, expected_digest):
        """Load a record matching the explicitly supplied digest."""

        if (
            not isinstance(expected_digest, str)
            or not re.fullmatch(
                r"[0-9a-f]{64}", expected_digest
            )
        ):
            raise ResponderError(
                "approval_confirmation_digest_invalid"
            )

        directory_fd = self._open_directory()

        try:
            flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | os.O_NONBLOCK
            )

            fd = os.open(
                self.path.name,
                flags,
                dir_fd=directory_fd,
            )

            with os.fdopen(fd, "rb") as handle:
                self._validate_file(handle.fileno())
                payload = handle.read(MAX_APPROVAL_BYTES + 1)

            if len(payload) > MAX_APPROVAL_BYTES:
                raise ResponderError(
                    "approval_file_size_invalid"
                )

            actual_digest = hashlib.sha256(
                payload
            ).hexdigest()

            if not hmac.compare_digest(
                actual_digest, expected_digest
            ):
                raise ResponderError(
                    "approval_confirmation_digest_mismatch"
                )

            try:
                approval = json.loads(payload)

                if (
                    not isinstance(approval, dict)
                    or canonical_json(approval).encode("utf-8")
                    != payload
                ):
                    raise ValueError("noncanonical approval")

            except (TypeError, ValueError) as exc:
                raise ResponderError(
                    "approval_record_corrupt"
                ) from exc

            return approval

        except OSError as exc:
            raise ResponderError(
                "approval_storage_unavailable"
            ) from exc

        finally:
            os.close(directory_fd)
