#!/usr/bin/env python3
"""Validate or explicitly synchronize the three packaged gateway client copies."""

from __future__ import annotations

import argparse
import os
import stat
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

CANONICAL_RELATIVE_PATH = PurePosixPath("shared/kubetee_gateway_client.py")
COPY_RELATIVE_PATHS = (
    PurePosixPath("skills/kubetee-gateway-quickstart/scripts/kubetee_gateway.py"),
    PurePosixPath("skills/kubetee-model-discovery/scripts/kubetee_gateway.py"),
    PurePosixPath("skills/kubetee-request-troubleshooting/scripts/kubetee_gateway.py"),
)
_SECURE_DIRECTORY_IO = (
    os.name == "posix"
    and hasattr(os, "O_NOFOLLOW")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
    and os.mkdir in os.supports_dir_fd
)


class _UnsafePath(OSError):
    pass


class _NotRegularFile(OSError):
    pass


def _is_safe_contained_path(repository: Path, relative: PurePosixPath) -> bool:
    if repository.is_symlink() or not repository.is_dir():
        return False
    candidate = repository
    for part in relative.parts:
        candidate /= part
        if candidate.is_symlink():
            return False
    try:
        candidate.resolve(strict=False).relative_to(repository.resolve(strict=True))
    except (OSError, ValueError):
        return False
    return True


def _same_identity(left: os.stat_result, right: os.stat_result) -> bool:
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _open_directory(path: Path, flags: int) -> int:
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise _UnsafePath(f"not a real directory: {path}")
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def _open_secure_parent(repository: Path, relative: PurePosixPath, *, create: bool = False) -> int:
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    descriptor = _open_directory(repository, directory_flags)
    try:
        for part in relative.parent.parts:
            try:
                child = os.open(part, directory_flags, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, dir_fd=descriptor)
                except FileExistsError:
                    pass
                child = os.open(part, directory_flags, dir_fd=descriptor)
            if not stat.S_ISDIR(os.fstat(child).st_mode):
                os.close(child)
                raise _UnsafePath(f"not a real directory component: {part}")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _open_secure_file(parent: int, name: str, flags: int) -> int:
    descriptor = os.open(
        name,
        flags | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        0o666,
        dir_fd=parent,
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise _NotRegularFile(name)
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _verify_secure_file(parent: int, name: str, descriptor: int) -> None:
    opened = os.fstat(descriptor)
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(current.st_mode) or not _same_identity(opened, current):
        raise _UnsafePath(f"file changed while open: {name}")


def _read_descriptor(descriptor: int) -> bytes:
    chunks = bytearray()
    while chunk := os.read(descriptor, 64 * 1024):
        chunks.extend(chunk)
    return bytes(chunks)


def _write_descriptor(descriptor: int, data: bytes) -> None:
    os.lseek(descriptor, 0, os.SEEK_SET)
    view = memoryview(data)
    written = 0
    while written < len(view):
        count = os.write(descriptor, view[written:])
        if count <= 0:
            raise OSError("short write")
        written += count
    os.ftruncate(descriptor, len(data))


def _secure_synchronize(repository: Path, *, write: bool) -> tuple[str, ...]:
    try:
        parent = _open_secure_parent(repository, CANONICAL_RELATIVE_PATH)
        try:
            descriptor = _open_secure_file(parent, CANONICAL_RELATIVE_PATH.name, os.O_RDONLY)
            try:
                _verify_secure_file(parent, CANONICAL_RELATIVE_PATH.name, descriptor)
                expected = _read_descriptor(descriptor)
                _verify_secure_file(parent, CANONICAL_RELATIVE_PATH.name, descriptor)
            finally:
                os.close(descriptor)
        finally:
            os.close(parent)
    except OSError:
        return (f"missing or unsafe canonical client: {CANONICAL_RELATIVE_PATH}",)

    errors = []
    for relative in COPY_RELATIVE_PATHS:
        try:
            parent = _open_secure_parent(repository, relative, create=write)
            try:
                flags = os.O_RDWR if write else os.O_RDONLY
                try:
                    descriptor = _open_secure_file(parent, relative.name, flags)
                except FileNotFoundError:
                    if not write:
                        errors.append(f"missing client copy: {relative}")
                        continue
                    descriptor = _open_secure_file(
                        parent,
                        relative.name,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    )
                    current = b""
                else:
                    _verify_secure_file(parent, relative.name, descriptor)
                    current = _read_descriptor(descriptor)
                    _verify_secure_file(parent, relative.name, descriptor)
                try:
                    if current == expected:
                        continue
                    if not write:
                        errors.append(f"client copy differs from canonical source: {relative}")
                        continue
                    _write_descriptor(descriptor, expected)
                    _verify_secure_file(parent, relative.name, descriptor)
                finally:
                    os.close(descriptor)
            finally:
                os.close(parent)
        except _NotRegularFile:
            errors.append(f"client copy is not a regular file: {relative}")
        except FileNotFoundError:
            errors.append(f"missing client copy: {relative}")
        except OSError:
            errors.append(f"unsafe symlink: {relative}")
    return tuple(errors)


def _fallback_synchronize(repository: Path, *, write: bool) -> tuple[str, ...]:
    """Conservative compatibility path; POSIX race resistance requires _SECURE_DIRECTORY_IO."""
    canonical = repository / CANONICAL_RELATIVE_PATH
    if not _is_safe_contained_path(repository, CANONICAL_RELATIVE_PATH) or not canonical.is_file():
        return (f"missing or unsafe canonical client: {CANONICAL_RELATIVE_PATH}",)
    expected = canonical.read_bytes()
    errors = []
    for relative in COPY_RELATIVE_PATHS:
        destination = repository / relative
        if not _is_safe_contained_path(repository, relative):
            errors.append(f"unsafe symlink: {relative}")
            continue
        if not destination.exists():
            if not write:
                errors.append(f"missing client copy: {relative}")
                continue
        elif not destination.is_file():
            errors.append(f"client copy is not a regular file: {relative}")
            continue
        elif destination.read_bytes() == expected:
            continue
        elif not write:
            errors.append(f"client copy differs from canonical source: {relative}")
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not _is_safe_contained_path(repository, relative):
            errors.append(f"unsafe symlink: {relative}")
            continue
        destination.write_bytes(expected)
    return tuple(errors)


def synchronize(root: Path | str, *, write: bool = False) -> tuple[str, ...]:
    """Return parity errors; modify destinations only when write=True.

    POSIX opens pinned parent directories and no-follow regular files. Other
    platforms retain conservative compatibility checks without claiming those
    POSIX inode-race guarantees.
    """

    repository = Path(root).absolute()
    if _SECURE_DIRECTORY_IO:
        return _secure_synchronize(repository, write=write)
    return _fallback_synchronize(repository, write=write)


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write",
        action="store_true",
        help="actually replace mismatched or missing packaged copies",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to this script's repository)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _argument_parser().parse_args(argv)
    errors = synchronize(arguments.root, write=arguments.write)
    for error in errors:
        print(error, file=__import__("sys").stderr)
    if errors:
        return 1
    action = "synchronized" if arguments.write else "validated"
    print(f"{action} {len(COPY_RELATIVE_PATHS)} exact gateway client copies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
