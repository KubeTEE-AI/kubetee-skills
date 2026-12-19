#!/usr/bin/env python3
"""Validate and deterministically package KubeTEE skills."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import sys
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import yaml

MAX_PACKAGE_BYTES = 10 * 1024 * 1024
_FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
_NAME_RE = re.compile(r"kubetee-[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_SEMVER_RE = re.compile(
    r"(0|[1-9]\d*)\."
    r"(0|[1-9]\d*)\."
    r"(0|[1-9]\d*)"
    r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
_WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{number}" for number in range(1, 10)}
    | {f"LPT{number}" for number in range(1, 10)}
    | {f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "¹²³"}
)


class ValidationError(Exception):
    """An ordinary input or validation failure with actionable messages."""

    def __init__(self, errors: str | Iterable[str]):
        self.errors = (errors,) if isinstance(errors, str) else tuple(errors)
        super().__init__("\n".join(self.errors))


class _MemberError(OSError):
    pass


class _PackageTooLarge(Exception):
    pass


@dataclass(frozen=True)
class Skill:
    name: str
    directory: Path
    members: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True)
class PackageResult:
    path: Path
    sha256: str


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Safe YAML loader that also rejects duplicate mapping keys."""


def _construct_unique_mapping(loader: _UniqueKeySafeLoader, node: yaml.MappingNode, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "unhashable mapping key",
                key_node.start_mark,
            ) from exc
        if duplicate:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate mapping key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def _raise_if_any(errors: list[str]) -> None:
    if errors:
        raise ValidationError(errors)


def discover_skills(repo_root: Path | str, selected: str | None = None) -> list[Path]:
    """Enumerate direct skills/*/SKILL.md entries, sorted by directory name."""

    root = Path(repo_root)
    skills_root = root / "skills"
    errors: list[str] = []
    if root.is_symlink() or not root.is_dir():
        raise ValidationError(f"repository root must be a real directory: {root}")
    if skills_root.is_symlink() or not skills_root.is_dir():
        raise ValidationError(f"skills directory must be a real directory: {skills_root}")

    discovered: list[Path] = []
    with os.scandir(skills_root) as entries:
        for entry in sorted(entries, key=lambda item: item.name):
            if selected is not None and entry.name != selected:
                continue
            path = Path(entry.path)
            if entry.is_symlink():
                if entry.is_dir() or (path / "SKILL.md").exists():
                    errors.append(f"{_display_path(path, root)}: symlinks are not allowed")
                continue
            if not entry.is_dir(follow_symlinks=False):
                continue
            skill_md = path / "SKILL.md"
            if skill_md.is_symlink() or skill_md.exists():
                discovered.append(path)

    if selected is not None and not discovered:
        errors.append(f"skill {selected!r} was not found directly under skills/")
    if selected is None and not discovered and not errors:
        errors.append("no skills/*/SKILL.md entries were found")
    _raise_if_any(errors)
    return discovered


def _unsafe_portable_path(relative: str) -> bool:
    path = PurePosixPath(relative)
    return (
        path.is_absolute()
        or "\\" in relative
        or any(part in {"", ".", ".."} for part in path.parts)
        or any(ord(character) < 32 for character in relative)
        or any(
            ":" in part
            or any(character in part for character in '<>"|?*')
            or part.endswith((".", " "))
            or part.split(".", 1)[0].upper() in _WINDOWS_DEVICE_NAMES
            for part in path.parts
        )
    )


def _hidden_or_cache(relative: str) -> bool:
    parts = PurePosixPath(relative).parts
    return any(part.startswith(".") or part == "__pycache__" for part in parts) or any(
        part.endswith((".pyc", ".pyo")) for part in parts
    )


def _read_regular_snapshot(
    path: Path,
    relative: str,
    parent: int | None,
    limit: int,
) -> bytes:
    """Read only a pinned regular file, once, with an aggregate size budget."""
    descriptor = None
    before = None
    try:
        if parent is None:
            before = path.stat(follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                raise _MemberError("must be a regular file")
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            descriptor = os.open(path, flags)
        else:
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            descriptor = os.open(relative, flags, dir_fd=parent)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise _MemberError("must be a regular file")
        if opened.st_size > limit:
            raise _PackageTooLarge
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(descriptor, min(64 * 1024, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > limit:
            raise _PackageTooLarge
        if parent is None:
            current = path.stat(follow_symlinks=False)
        else:
            current = os.stat(relative, dir_fd=parent, follow_symlinks=False)
        expected = before if before is not None else os.fstat(descriptor)
        if (
            not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
            or (expected.st_dev, expected.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            raise _MemberError("file changed during validation")
        return bytes(data)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _collect_members(skill_dir: Path, root: Path) -> tuple[list[tuple[str, bytes]], list[str]]:
    members: list[tuple[str, bytes]] = []
    errors: list[str] = []
    secure_io = os.name == "posix" and hasattr(os, "O_NOFOLLOW")
    total_size = 0

    def fail(path: Path, message: str) -> None:
        errors.append(f"{_display_path(path, root)}: {message}")

    def open_directory(path: Path, parent: int | None, name: str) -> int | None:
        if not secure_io:
            return None
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
        if parent is None:
            descriptor = os.open(path, flags)
        else:
            descriptor = os.open(name, flags, dir_fd=parent)
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            raise _MemberError("must be a real directory")
        return descriptor

    def visit_file(path: Path, relative: str, parent: int | None) -> None:
        nonlocal total_size
        if _unsafe_portable_path(relative):
            fail(path, "unsafe portable path")
            return
        if _hidden_or_cache(relative):
            fail(path, "hidden or cache files are not allowed")
            return
        try:
            raw = _read_regular_snapshot(
                path,
                relative.rsplit("/", 1)[-1],
                parent,
                max(0, MAX_PACKAGE_BYTES - total_size),
            )
        except _PackageTooLarge:
            total_size = MAX_PACKAGE_BYTES + 1
            return
        except _MemberError as exc:
            fail(path, str(exc))
            return
        except OSError as exc:
            fail(path, f"cannot inspect file: {exc.strerror or exc}")
            return
        total_size += len(raw)
        members.append((relative, raw))

    def walk(directory: Path, prefix: str, parent: int | None) -> None:
        try:
            with os.scandir(parent if parent is not None else directory) as entries:
                ordered = sorted(entries, key=lambda item: item.name)
        except OSError as exc:
            fail(directory, f"cannot read directory: {exc.strerror or exc}")
            return
        for entry in ordered:
            path = directory / entry.name
            relative = f"{prefix}/{entry.name}"
            if entry.is_symlink():
                fail(path, "symlinks are not allowed")
            elif _unsafe_portable_path(relative) or _hidden_or_cache(relative):
                if _unsafe_portable_path(relative):
                    fail(path, "unsafe portable path")
                else:
                    fail(path, "hidden or cache files are not allowed")
            elif entry.is_dir(follow_symlinks=False):
                try:
                    child = open_directory(path, parent, entry.name)
                except OSError as exc:
                    fail(path, f"cannot read directory: {exc.strerror or exc}")
                    continue
                try:
                    walk(path, relative, child)
                finally:
                    if child is not None:
                        os.close(child)
            elif entry.is_file(follow_symlinks=False):
                visit_file(path, relative, parent)
            else:
                fail(path, "must be a regular file")

    skill_md = skill_dir / "SKILL.md"
    try:
        skill_parent = open_directory(skill_dir, None, skill_dir.name)
    except OSError as exc:
        fail(skill_dir, f"cannot read directory: {exc.strerror or exc}")
        return [], errors
    try:
        try:
            with os.scandir(skill_parent if skill_parent is not None else skill_dir) as entries:
                top_level = sorted(entries, key=lambda item: item.name)
        except OSError as exc:
            fail(skill_dir, f"cannot read directory: {exc.strerror or exc}")
            return [], errors

        skill_entry = next((entry for entry in top_level if entry.name == "SKILL.md"), None)
        if skill_entry is None:
            fail(skill_md, "file is required")
        elif skill_entry.is_symlink():
            fail(skill_md, "symlinks are not allowed")
        elif not skill_entry.is_file(follow_symlinks=False):
            fail(skill_md, "must be a regular file")
        else:
            visit_file(skill_md, "SKILL.md", skill_parent)

        for entry in top_level:
            if entry.name == "SKILL.md":
                continue
            path = skill_dir / entry.name
            package_relative = entry.name
            if entry.is_symlink():
                fail(path, "symlinks are not allowed")
            elif _unsafe_portable_path(package_relative):
                fail(path, "unsafe portable path")
            elif _hidden_or_cache(package_relative):
                fail(path, "hidden or cache files are not allowed")
            elif entry.name not in {"scripts", "references"}:
                fail(path, "only scripts/ and references/ may accompany SKILL.md")
            elif not entry.is_dir(follow_symlinks=False):
                fail(path, "scripts and references must be directories")
            else:
                try:
                    child = open_directory(path, skill_parent, entry.name)
                except OSError as exc:
                    fail(path, f"cannot read directory: {exc.strerror or exc}")
                    continue
                try:
                    walk(path, entry.name, child)
                finally:
                    if child is not None:
                        os.close(child)
    finally:
        if skill_parent is not None:
            os.close(skill_parent)

    if total_size > MAX_PACKAGE_BYTES:
        errors.append(
            f"{_display_path(skill_dir, root)}: package exceeds 10 MiB ({total_size} bytes)"
        )
    return sorted(members, key=lambda member: member[0]), errors


def _parse_skill_md(raw: bytes, path: Path, root: Path) -> tuple[dict | None, list[str]]:
    label = _display_path(path, root)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, [f"{label}: must be valid UTF-8 ({exc})"]

    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n") != "---":
        return None, [f"{label}: must start with an exact '---' line"]
    closing = None
    for index, line in enumerate(lines[1:], start=1):
        if line.rstrip("\r\n") == "---":
            closing = index
            break
    if closing is None:
        return None, [f"{label}: missing exact closing '---' delimiter"]

    yaml_text = "".join(lines[1:closing])
    body = "".join(lines[closing + 1 :])
    try:
        if any(
            isinstance(token, yaml.tokens.TagToken)
            for token in yaml.scan(yaml_text, Loader=yaml.SafeLoader)
        ):
            return None, [f"{label}: explicit YAML tags are not allowed"]
        frontmatter = yaml.load(yaml_text, Loader=_UniqueKeySafeLoader)
    except ValueError as exc:
        return None, [f"{label}: {exc}"]
    except yaml.YAMLError as exc:
        problem = getattr(exc, "problem", None) or str(exc)
        mark = getattr(exc, "problem_mark", None)
        location = f" at {mark}" if mark is not None else ""
        return None, [f"{label}: invalid YAML: {problem}{location}"]

    if not isinstance(frontmatter, dict):
        return None, [f"{label}: frontmatter must be a YAML mapping"]
    errors = []
    if not body.strip():
        errors.append(f"{label}: body must be nonempty")
    return frontmatter, errors


def _validate_frontmatter(frontmatter: dict, skill_dir: Path, root: Path) -> list[str]:
    label = _display_path(skill_dir / "SKILL.md", root)
    errors: list[str] = []

    name = frontmatter.get("name")
    if not isinstance(name, str) or len(name) > 64 or _NAME_RE.fullmatch(name) is None:
        errors.append(
            f"{label}: name must be kubetee- followed by lowercase hyphenated segments "
            "and at most 64 characters"
        )
    elif name != skill_dir.name:
        errors.append(f"{label}: name {name!r} must match parent directory {skill_dir.name!r}")

    description = frontmatter.get("description")
    if not isinstance(description, str) or not description.strip():
        errors.append(f"{label}: description must be a nonempty string")
    elif len(description) > 1024:
        errors.append(f"{label}: description must be at most 1024 characters")

    if frontmatter.get("license") != "PolyForm-Shield-1.0.0":
        errors.append(f"{label}: license must be exactly 'PolyForm-Shield-1.0.0'")

    metadata = frontmatter.get("metadata")
    if not isinstance(metadata, dict):
        errors.append(f"{label}: metadata must be a YAML mapping")
    else:
        if metadata.get("author") != "KubeTEE-AI":
            errors.append(f"{label}: metadata.author must be exactly 'KubeTEE-AI'")
        version = metadata.get("version")
        if not isinstance(version, str) or _SEMVER_RE.fullmatch(version) is None:
            errors.append(f"{label}: metadata.version must be a semantic version")

    compatibility = frontmatter.get("compatibility")
    if not isinstance(compatibility, str) or not compatibility.strip():
        errors.append(f"{label}: compatibility must be a nonempty string")
    return errors


def validate_repository(repo_root: Path | str, selected: str | None = None) -> list[Skill]:
    """Validate all selected skills and return their verified package members."""

    root = Path(repo_root)
    directories = discover_skills(root, selected)
    skills: list[Skill] = []
    errors: list[str] = []
    for directory in directories:
        members, member_errors = _collect_members(directory, root)
        skill_md = dict(members).get("SKILL.md")
        if skill_md is None:
            frontmatter, parse_errors = None, []
        else:
            frontmatter, parse_errors = _parse_skill_md(skill_md, directory / "SKILL.md", root)
        skill_errors = member_errors + parse_errors
        if frontmatter is not None:
            skill_errors += _validate_frontmatter(frontmatter, directory, root)
        if skill_errors:
            errors.extend(skill_errors)
        else:
            assert frontmatter is not None  # Parse failures always add an error.
            skills.append(Skill(frontmatter["name"], directory, tuple(members)))
    _raise_if_any(errors)
    return skills


def _check_output_directory(output: Path) -> None:
    if output.is_symlink():
        raise ValidationError(f"output directory must not be a symlink: {output}")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValidationError(f"output directory must be absent or empty: {output}")


def _write_archive(skill: Skill, output: Path) -> PackageResult:
    destination = output / f"{skill.name}.zip"
    temporary = output / f".{skill.name}.zip.tmp"
    try:
        with zipfile.ZipFile(temporary, mode="x", compression=zipfile.ZIP_DEFLATED) as archive:
            for relative, contents in skill.members:
                info = zipfile.ZipInfo(relative, date_time=_FIXED_ZIP_TIME)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, contents, compresslevel=9)
        if temporary.stat().st_size > MAX_PACKAGE_BYTES:
            raise ValidationError(f"{skill.directory}: archive exceeds 10 MiB")
        digest = hashlib.sha256(temporary.read_bytes()).hexdigest()
        temporary.replace(destination)
        return PackageResult(destination, digest)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def package_skills(
    repo_root: Path | str,
    output_directory: Path | str,
    selected: str | None = None,
) -> list[PackageResult]:
    """Validate before writing, then create one deterministic ZIP per selected skill."""

    skills = validate_repository(repo_root, selected)
    output = Path(output_directory)
    _check_output_directory(output)
    output.mkdir(parents=True, exist_ok=True)
    return [_write_archive(skill, output) for skill in skills]


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate", help="validate repository skills")
    validate_parser.add_argument("repo_root", type=Path)
    validate_parser.add_argument("--skill", help="validate only this skill")

    package_parser = subparsers.add_parser("package", help="package repository skills")
    package_parser.add_argument("repo_root", type=Path)
    package_parser.add_argument("output_directory", type=Path)
    package_parser.add_argument("--skill", help="package only this skill")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _argument_parser().parse_args(argv)
    try:
        if arguments.command == "validate":
            for skill in validate_repository(arguments.repo_root, arguments.skill):
                print(f"validated {skill.name}")
        else:
            for result in package_skills(
                arguments.repo_root,
                arguments.output_directory,
                arguments.skill,
            ):
                print(f"{result.path}  {result.sha256}")
    except ValidationError as exc:
        for error in exc.errors:
            print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
