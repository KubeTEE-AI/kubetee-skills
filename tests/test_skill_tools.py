import hashlib
import io
import os
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import skill_tools
from skill_tools import (
    MAX_PACKAGE_BYTES,
    ValidationError,
    _unsafe_portable_path,
    discover_skills,
    package_skills,
    validate_repository,
)
from sync_gateway_client import COPY_RELATIVE_PATHS, synchronize


def frontmatter(
    name="kubetee-example",
    *,
    description="A synthetic test skill.",
    license="PolyForm-Shield-1.0.0",
    author="KubeTEE-AI",
    version="1.2.3",
    compatibility="Python 3.10+",
):
    return (
        f"name: {name}\n"
        f"description: {description}\n"
        f"license: {license}\n"
        "metadata:\n"
        f"  author: {author}\n"
        f"  version: {version}\n"
        f"compatibility: {compatibility}\n"
    )


def make_skill(
    root,
    name="kubetee-example",
    *,
    metadata=None,
    body="Use this synthetic skill.\n",
    document=None,
):
    skill_dir = root / "skills" / name
    skill_dir.mkdir(parents=True)
    if document is None:
        document = f"---\n{metadata or frontmatter(name)}---\n{body}"
    (skill_dir / "SKILL.md").write_text(document, encoding="utf-8")
    return skill_dir


def validation_errors(root, selected=None):
    with pytest.raises(ValidationError) as caught:
        validate_repository(root, selected)
    return caught.value.errors


def make_sync_repository(root):
    canonical = root / "shared" / "kubetee_gateway_client.py"
    canonical.parent.mkdir(parents=True)
    canonical.write_bytes(b"canonical\n")
    destinations = [root / relative for relative in COPY_RELATIVE_PATHS]
    for destination in destinations:
        destination.parent.mkdir(parents=True)
        destination.write_bytes(b"canonical\n")
    return canonical, destinations


def test_sync_rejects_symlinked_shared_directory_without_reading_outside(tmp_path):
    outside = tmp_path / "outside"
    canonical, _ = make_sync_repository(outside)
    canary = outside / "canary.txt"
    canary.write_bytes(b"unchanged\n")
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "shared").symlink_to(canonical.parent, target_is_directory=True)

    errors = synchronize(repository, write=True)

    assert errors == ("missing or unsafe canonical client: shared/kubetee_gateway_client.py",)
    assert canonical.read_bytes() == b"canonical\n"
    assert canary.read_bytes() == b"unchanged\n"
    assert not (repository / "skills").exists()


def test_sync_rejects_symlinked_skills_directory_without_writing_outside(tmp_path):
    repository = tmp_path / "repository"
    make_sync_repository(repository)
    outside = tmp_path / "outside"
    make_sync_repository(outside)
    canary = outside / "canary.txt"
    canary.write_bytes(b"unchanged\n")
    (repository / "skills").rename(tmp_path / "local-skills")
    (repository / "skills").symlink_to(outside / "skills", target_is_directory=True)

    errors = synchronize(repository, write=True)

    assert errors == tuple(f"unsafe symlink: {relative}" for relative in COPY_RELATIVE_PATHS)
    assert canary.read_bytes() == b"unchanged\n"
    assert all(
        (outside / relative).read_bytes() == b"canonical\n" for relative in COPY_RELATIVE_PATHS
    )


def test_sync_rejects_symlinked_repository_root_without_writing_outside(tmp_path):
    outside = tmp_path / "outside"
    _, destinations = make_sync_repository(outside)
    for destination in destinations:
        destination.write_bytes(b"stale\n")
    canary = outside / "canary.txt"
    canary.write_bytes(b"unchanged\n")
    repository = tmp_path / "repository"
    try:
        repository.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation requires unavailable privilege (winerror 1314)")
        raise

    errors = synchronize(repository, write=True)

    assert errors == ("missing or unsafe canonical client: shared/kubetee_gateway_client.py",)
    assert canary.read_bytes() == b"unchanged\n"
    assert all(destination.read_bytes() == b"stale\n" for destination in destinations)


@pytest.mark.parametrize(
    "component",
    ["skill", "scripts"],
    ids=["skill-directory", "scripts-directory"],
)
def test_sync_rejects_symlinked_destination_parent_without_writing_outside(tmp_path, component):
    repository = tmp_path / "repository"
    make_sync_repository(repository)
    relative = COPY_RELATIVE_PATHS[0]
    destination = repository.joinpath(*relative.parts)
    outside_destination = tmp_path / "outside" / Path(*relative.parts)
    outside_destination.parent.mkdir(parents=True)
    outside_destination.write_bytes(b"stale\n")
    canary = outside_destination.parents[2] / "canary.txt"
    canary.write_bytes(b"unchanged\n")

    target = destination.parent.parent if component == "skill" else destination.parent
    outside_target = (
        outside_destination.parent.parent if component == "skill" else outside_destination.parent
    )
    target.rename(tmp_path / f"local-{component}")
    target.symlink_to(outside_target, target_is_directory=True)

    errors = synchronize(repository, write=True)

    assert errors == (f"unsafe symlink: {relative}",)
    assert outside_destination.read_bytes() == b"stale\n"
    assert canary.read_bytes() == b"unchanged\n"


def _install_final_open_symlink_race(monkeypatch, target, outside):
    """Swap in a real symlink immediately before either path or dir-fd open."""
    original_io_open = io.open
    original_os_open = os.open
    swapped = False

    def swap():
        nonlocal swapped
        if target.exists() or target.is_symlink():
            target.rename(target.with_name(f"{target.name}.preserved"))
        target.symlink_to(outside)
        swapped = True

    def racing_io_open(file, mode="r", *args, **kwargs):
        if not swapped and Path(file) == target and any(flag in mode for flag in "wa+"):
            swap()
        return original_io_open(file, mode, *args, **kwargs)

    def racing_os_open(file, flags, *args, **kwargs):
        writes = flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC)
        if not swapped and str(file) == target.name and writes:
            swap()
        return original_os_open(file, flags, *args, **kwargs)

    monkeypatch.setattr(io, "open", racing_io_open)
    monkeypatch.setattr(os, "open", racing_os_open)
    return lambda: swapped


def _install_final_read_symlink_race(monkeypatch, target, outside):
    original_io_open = io.open
    original_os_open = os.open
    swapped = False

    def swap():
        nonlocal swapped
        target.rename(target.with_name(f"{target.name}.preserved"))
        target.symlink_to(outside)
        swapped = True

    def racing_io_open(file, mode="r", *args, **kwargs):
        if not swapped and Path(file) == target and "r" in mode:
            swap()
        return original_io_open(file, mode, *args, **kwargs)

    def racing_os_open(file, flags, *args, **kwargs):
        reads = not flags & (os.O_WRONLY | os.O_RDWR)
        if not swapped and str(file) == target.name and reads:
            swap()
        return original_os_open(file, flags, *args, **kwargs)

    monkeypatch.setattr(io, "open", racing_io_open)
    monkeypatch.setattr(os, "open", racing_os_open)
    return lambda: swapped


@pytest.mark.skipif(os.name == "nt", reason="POSIX no-follow race fixture")
@pytest.mark.parametrize("initially_missing", [False, True], ids=["existing", "absent-child"])
def test_sync_rejects_final_symlink_swap_at_the_actual_open(
    tmp_path, monkeypatch, initially_missing
):
    repository = tmp_path / "repository"
    _, destinations = make_sync_repository(repository)
    relative = COPY_RELATIVE_PATHS[0]
    destination = destinations[0]
    destination.write_bytes(b"stale\n")
    if initially_missing:
        destination.rename(tmp_path / "preserved-original-copy")
    outside = tmp_path / "outside-client.py"
    outside.write_bytes(b"outside-original-marker\n")
    did_swap = _install_final_open_symlink_race(monkeypatch, destination, outside)

    errors = synchronize(repository, write=True)

    assert did_swap()
    assert errors == (f"unsafe symlink: {relative}",)
    assert outside.read_bytes() == b"outside-original-marker\n"
    assert all(path.read_bytes() == b"canonical\n" for path in destinations[1:])


@pytest.mark.skipif(os.name == "nt", reason="POSIX no-follow race fixture")
def test_sync_rejects_canonical_symlink_swap_at_the_actual_read(tmp_path, monkeypatch):
    repository = tmp_path / "repository"
    canonical, destinations = make_sync_repository(repository)
    outside = tmp_path / "outside-canonical.py"
    outside.write_bytes(b"outside-canonical-marker\n")
    did_swap = _install_final_read_symlink_race(monkeypatch, canonical, outside)

    errors = synchronize(repository, write=True)

    assert did_swap()
    assert errors == ("missing or unsafe canonical client: shared/kubetee_gateway_client.py",)
    assert outside.read_bytes() == b"outside-canonical-marker\n"
    assert all(path.read_bytes() == b"canonical\n" for path in destinations)


def test_discovery_is_direct_sorted_and_supports_selection(tmp_path):
    alpha = make_skill(tmp_path, "kubetee-alpha")
    beta = make_skill(tmp_path, "kubetee-beta")
    nested = alpha / "scripts" / "nested"
    nested.mkdir(parents=True)
    (nested / "SKILL.md").write_text("not a top-level skill", encoding="utf-8")

    assert discover_skills(tmp_path) == [alpha, beta]
    assert discover_skills(tmp_path, "kubetee-beta") == [beta]
    assert validation_errors(tmp_path, "kubetee-missing") == (
        "skill 'kubetee-missing' was not found directly under skills/",
    )


def test_happy_path_packages_optional_files_with_exact_deterministic_metadata(tmp_path):
    skill = make_skill(tmp_path)
    (skill / "scripts").mkdir()
    script = skill / "scripts" / "run.py"
    script.write_text("print('synthetic')\n", encoding="utf-8")
    script.chmod(0o755)
    (skill / "references" / "nested").mkdir(parents=True)
    reference = skill / "references" / "nested" / "guide.txt"
    reference.write_text("Legitimate text with #, ---, and Unicode: café\n", encoding="utf-8")

    validated = validate_repository(tmp_path)
    assert [item.name for item in validated] == ["kubetee-example"]
    result = package_skills(tmp_path, tmp_path / "out")[0]

    assert result.path == tmp_path / "out" / "kubetee-example.zip"
    assert result.sha256 == hashlib.sha256(result.path.read_bytes()).hexdigest()
    with zipfile.ZipFile(result.path) as archive:
        assert archive.namelist() == [
            "SKILL.md",
            "references/nested/guide.txt",
            "scripts/run.py",
        ]
        assert archive.read("references/nested/guide.txt") == reference.read_bytes()
        for info in archive.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.create_system == 3
            assert stat.S_IMODE(info.external_attr >> 16) == 0o644
            assert not stat.S_ISLNK(info.external_attr >> 16)
            assert info.external_attr >> 16 == 0o100644


def test_same_input_is_byte_identical_across_two_output_directories(tmp_path):
    skill = make_skill(tmp_path)
    (skill / "scripts").mkdir()
    (skill / "scripts" / "tool.py").write_text("print('stable')\n", encoding="utf-8")

    first = package_skills(tmp_path, tmp_path / "first")[0]
    second = package_skills(tmp_path, tmp_path / "second")[0]

    assert first.path.read_bytes() == second.path.read_bytes()
    assert first.sha256 == second.sha256


def test_packaging_uses_validated_byte_snapshots_after_member_symlink_swaps(tmp_path, monkeypatch):
    skill = make_skill(tmp_path)
    script = skill / "scripts" / "tool.py"
    script.parent.mkdir()
    script.write_bytes(b"validated-script-bytes\n")
    document = skill / "SKILL.md"
    expected = {document: document.read_bytes(), script: script.read_bytes()}
    outside = {}
    original_zip_file = skill_tools.zipfile.ZipFile
    swapped = False

    def swap_members_before_first_archive(*args, **kwargs):
        nonlocal swapped
        if not swapped:
            for index, source in enumerate(expected):
                marker = tmp_path / f"outside-{index}.txt"
                marker.write_bytes(f"outside-marker-{index}\n".encode())
                outside[source] = marker
                source.rename(source.with_name(f"{source.name}.preserved"))
                source.symlink_to(marker)
            swapped = True
        return original_zip_file(*args, **kwargs)

    monkeypatch.setattr(skill_tools.zipfile, "ZipFile", swap_members_before_first_archive)

    result = package_skills(tmp_path, tmp_path / "out")[0]

    assert swapped
    with zipfile.ZipFile(result.path) as archive:
        assert archive.read("SKILL.md") == expected[document]
        assert archive.read("scripts/tool.py") == expected[script]
        assert archive.testzip() is None
    for index, marker in enumerate(outside.values()):
        assert marker.read_bytes() == f"outside-marker-{index}\n".encode()


@pytest.mark.parametrize(
    "document, expected",
    [
        ("\ufeff---\nname: kubetee-example\n---\nbody\n", "must start with an exact '---' line"),
        ("---yaml\nname: kubetee-example\n---\nbody\n", "must start with an exact '---' line"),
        ("---\nname: kubetee-example\nbody\n", "missing exact closing '---' delimiter"),
        ("---\nname: [\n---\nbody\n", "invalid YAML"),
        ("---\n- name\n---\nbody\n", "frontmatter must be a YAML mapping"),
    ],
)
def test_bad_frontmatter_is_actionable(tmp_path, document, expected):
    make_skill(tmp_path, document=document)
    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert errors[0].startswith("skills/kubetee-example/SKILL.md: ")
    assert expected in errors[0]


def test_skill_md_must_be_utf8_and_body_nonempty(tmp_path):
    skill = make_skill(tmp_path)
    (skill / "SKILL.md").write_bytes(b"---\nname: \xff\n---\nbody\n")
    assert "must be valid UTF-8" in validation_errors(tmp_path)[0]

    make_skill(tmp_path, "kubetee-empty", metadata=frontmatter("kubetee-empty"), body=" \n\t")
    errors = validation_errors(tmp_path)
    assert any(error.endswith("body must be nonempty") for error in errors)


@pytest.mark.parametrize(
    "tagged",
    [
        "name: !!str kubetee-example",
        "name: !!python/object/new:builtins.str ['kubetee-example']",
    ],
)
def test_explicit_or_unsafe_yaml_tags_are_rejected(tmp_path, tagged):
    make_skill(tmp_path, document=f"---\n{tagged}\n---\nbody\n")
    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "explicit YAML tags are not allowed" in errors[0]


def test_duplicate_yaml_mapping_keys_are_rejected(tmp_path):
    metadata = frontmatter() + "description: A duplicate key.\n"
    make_skill(tmp_path, metadata=metadata)
    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "duplicate mapping key 'description'" in errors[0]


@pytest.mark.parametrize(
    "name",
    [
        "example",
        "kubetee-",
        "kubetee-Example",
        "kubetee-two_words",
        "kubetee-" + "a" * 57,
    ],
)
def test_name_format_prefix_and_length_are_enforced(tmp_path, name):
    make_skill(tmp_path, name)
    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "name must be kubetee- followed by lowercase hyphenated segments" in errors[0]


def test_name_must_match_parent_directory(tmp_path):
    make_skill(tmp_path, metadata=frontmatter("kubetee-other"))
    assert validation_errors(tmp_path) == (
        (
            "skills/kubetee-example/SKILL.md: name 'kubetee-other' must match parent directory "
            "'kubetee-example'"
        ),
    )


@pytest.mark.parametrize("description", ["", " ", "x" * 1025])
def test_description_is_nonempty_and_at_most_1024_characters(tmp_path, description):
    make_skill(tmp_path, metadata=frontmatter(description=description))
    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "description" in errors[0]


def test_description_1024_character_boundary_is_accepted(tmp_path):
    make_skill(tmp_path, metadata=frontmatter(description="x" * 1024))
    assert validate_repository(tmp_path)[0].name == "kubetee-example"


@pytest.mark.parametrize("license_value", ["Apache-2.0", "mit", ""])
def test_only_mit_license_is_accepted(tmp_path, license_value):
    make_skill(tmp_path, metadata=frontmatter(license=license_value))
    assert validation_errors(tmp_path)[0].endswith(
        "license must be exactly 'PolyForm-Shield-1.0.0'"
    )


@pytest.mark.parametrize(
    "metadata, expected",
    [
        (
            frontmatter().replace("  author: KubeTEE-AI\n", ""),
            "metadata.author must be exactly 'KubeTEE-AI'",
        ),
        (frontmatter(author="Someone Else"), "metadata.author must be exactly 'KubeTEE-AI'"),
        (frontmatter(version="1.2"), "metadata.version must be a semantic version"),
        (frontmatter(version="v1.2.3"), "metadata.version must be a semantic version"),
        (frontmatter(version="1.02.3"), "metadata.version must be a semantic version"),
        (frontmatter(version="1.2.3-01"), "metadata.version must be a semantic version"),
        (frontmatter(compatibility=""), "compatibility must be a nonempty string"),
        (frontmatter(compatibility="3"), "compatibility must be a nonempty string"),
    ],
)
def test_author_semver_and_compatibility_are_enforced(tmp_path, metadata, expected):
    make_skill(tmp_path, metadata=metadata)
    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert expected in errors[0]


def test_valid_semver_prerelease_and_build_are_accepted(tmp_path):
    make_skill(tmp_path, metadata=frontmatter(version="1.2.3-rc.1+build.5"))
    assert validate_repository(tmp_path)[0].name == "kubetee-example"


def test_symlinked_package_member_is_rejected_not_followed(tmp_path):
    repo = tmp_path / "repo"
    skill = make_skill(repo)
    outside = tmp_path / "outside.txt"
    outside.write_text("external secret-shaped text", encoding="utf-8")
    (skill / "references").mkdir()
    (skill / "references" / "linked.txt").symlink_to(outside)

    errors = validation_errors(repo)
    assert len(errors) == 1
    assert "symlinks are not allowed" in errors[0]
    assert not (repo / "out").exists()


def test_symlinked_skill_directory_is_rejected(tmp_path):
    repo = tmp_path / "repo"
    real_root = tmp_path / "real"
    skill = make_skill(real_root)
    (repo / "skills").mkdir(parents=True)
    (repo / "skills" / "kubetee-example").symlink_to(skill, target_is_directory=True)

    errors = validation_errors(repo)
    assert len(errors) == 1
    assert "symlinks are not allowed" in errors[0]


def test_hidden_cache_and_unexpected_package_files_are_rejected(tmp_path):
    skill = make_skill(tmp_path)
    (skill / ".hidden").write_text("hidden", encoding="utf-8")
    cache = skill / "scripts" / "__pycache__"
    cache.mkdir(parents=True)
    (cache / "run.pyc").write_bytes(b"cache")
    (skill / "notes.txt").write_text("not in package layout", encoding="utf-8")

    errors = validation_errors(tmp_path)
    assert len(errors) == 3
    assert any("hidden or cache files are not allowed" in error for error in errors)
    assert any("only scripts/ and references/ may accompany SKILL.md" in error for error in errors)


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO fixture")
def test_non_file_package_member_is_rejected(tmp_path):
    skill = make_skill(tmp_path)
    (skill / "references").mkdir()
    os.mkfifo(skill / "references" / "pipe")

    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "must be a regular file" in errors[0]


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX treats backslash as a literal filename character; Windows uses it as a separator",
)
def test_portable_zip_path_traversal_spellings_are_rejected(tmp_path):
    skill = make_skill(tmp_path)
    (skill / "references").mkdir()
    (skill / "references" / "..\\escape.txt").write_text("traversal", encoding="utf-8")

    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "unsafe portable path" in errors[0]
    assert not (tmp_path / "escape.txt").exists()


@pytest.mark.parametrize(
    "relative",
    [r"..\escape.txt", r"references\..\escape.txt", r"references\nested\..\escape.txt"],
    ids=["windows-parent-first", "windows-parent-second", "windows-parent-third"],
)
def test_windows_native_traversal_spellings_are_rejected_on_every_platform(relative):
    assert _unsafe_portable_path(relative)


@pytest.mark.parametrize(
    "relative",
    [
        "bad:name.txt",
        "references/bad:name.txt",
        "C:/escape.txt",
        "bad./file.txt",
        "references/bad./file.txt",
        "bad /file.txt",
        "references/bad /file.txt",
        "references/file.txt.",
        "references/file.txt ",
        "CON",
        "references/prn.txt",
        "Aux.py",
        "references/NUL.md",
        "COM1",
        "references/com9.py",
        "LPT1",
        "references/lPt9.reference",
        "references/CON.backup",
    ],
    ids=[
        "ads-first-component",
        "ads-subsequent-component",
        "windows-drive-colon",
        "trailing-dot-first-component",
        "trailing-dot-subsequent-component",
        "trailing-space-first-component",
        "trailing-space-subsequent-component",
        "trailing-dot-leaf",
        "trailing-space-leaf",
        "device-con",
        "device-prn-extension-mixed-case",
        "device-aux-mixed-case",
        "device-nul-extension-uppercase",
        "device-com1",
        "device-com9-extension-lowercase",
        "device-lpt1",
        "device-lpt9-extension-mixed-case",
        "device-con-multiple-extensions",
    ],
)
def test_nonportable_windows_filename_components_are_rejected_on_every_platform(relative):
    assert _unsafe_portable_path(relative)


_WINDOWS_FORBIDDEN_PATHS = [
    template.format(character=character)
    for character in '<>"|?*'
    for template in (
        "bad{character}/file.txt",
        "references/bad{character}/nested.txt",
        "references/nested/file{character}.txt",
    )
]
_WINDOWS_FORBIDDEN_PACKAGE_PATHS = [
    template.format(character=character)
    for character in '<>"|?*'
    for template in (
        "references/bad{character}/nested.txt",
        "references/nested/file{character}.txt",
    )
]
_WINDOWS_SAFE_NEAR_MISSES = [
    "scripts/angle-less-than.py",
    "references/question-mark.txt",
    "references/nested/star-word.txt",
    "references/single'quote.txt",
    "references/brackets[ok].txt",
    "references/COM1-notes.txt",
    "references/COMING.txt",
    "references/LPT1-notes.txt",
    "references/CONIN$-notes.txt",
]
_WINDOWS_CONSOLE_AND_SUPERSCRIPT_DEVICES = (
    "CONIN$",
    "CONOUT$",
    *(f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "¹²³"),
)


@pytest.mark.parametrize("device", _WINDOWS_CONSOLE_AND_SUPERSCRIPT_DEVICES)
@pytest.mark.parametrize("suffix", ["", ".txt", ".backup"])
def test_windows_console_and_superscript_device_stems_are_rejected(device, suffix):
    assert _unsafe_portable_path(f"references/{device.lower()}{suffix}")


@pytest.mark.skipif(os.name == "nt", reason="POSIX nonportable filename fixture")
@pytest.mark.parametrize("device", _WINDOWS_CONSOLE_AND_SUPERSCRIPT_DEVICES)
def test_windows_console_and_superscript_devices_fail_repository_validation(tmp_path, device):
    skill = make_skill(tmp_path)
    packaged_file = skill / "references" / f"{device}.txt"
    packaged_file.parent.mkdir(parents=True)
    packaged_file.write_text("synthetic\n", encoding="utf-8")

    errors = validation_errors(tmp_path)

    assert len(errors) == 1
    assert errors[0].endswith("unsafe portable path")


@pytest.mark.parametrize("relative", _WINDOWS_FORBIDDEN_PATHS)
def test_every_windows_forbidden_character_is_rejected_in_each_component(relative):
    assert _unsafe_portable_path(relative)


@pytest.mark.parametrize("relative", _WINDOWS_SAFE_NEAR_MISSES)
def test_windows_safe_near_misses_are_accepted_on_every_platform(relative):
    assert not _unsafe_portable_path(relative)


@pytest.mark.skipif(
    os.name == "nt",
    reason="Windows cannot create these deliberately nonportable filename fixtures",
)
@pytest.mark.parametrize("relative", _WINDOWS_FORBIDDEN_PACKAGE_PATHS)
def test_every_windows_forbidden_character_fails_repository_validation(tmp_path, relative):
    skill = make_skill(tmp_path)
    packaged_file = skill.joinpath(*relative.split("/"))
    packaged_file.parent.mkdir(parents=True, exist_ok=True)
    packaged_file.write_text("synthetic\n", encoding="utf-8")

    errors = validation_errors(tmp_path)

    assert len(errors) == 1
    assert errors[0].endswith("unsafe portable path")


@pytest.mark.skipif(
    os.name == "nt",
    reason="Windows cannot create these deliberately nonportable filename fixtures",
)
@pytest.mark.parametrize(
    "relative",
    [
        "references/ads:name.txt",
        "references/nested/trailing.",
        "references/trailing /nested.txt",
        "references/CON",
        "references/nested/cOm9.txt",
    ],
    ids=[
        "packaged-ads-leaf",
        "packaged-trailing-dot-subsequent",
        "packaged-trailing-space-directory",
        "packaged-device-first",
        "packaged-device-subsequent",
    ],
)
def test_nonportable_fixture_fails_repository_validation(tmp_path, relative):
    skill = make_skill(tmp_path)
    path = skill.joinpath(*relative.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("synthetic\n", encoding="utf-8")

    errors = validation_errors(tmp_path)

    assert len(errors) == 1
    assert errors[0].endswith("unsafe portable path")


def test_windows_portable_lookalikes_packages_normally(tmp_path):
    skill = make_skill(tmp_path)
    ordinary = [
        "scripts/run.py",
        "references/nested/connection.txt",
        "references/report.CON",
        "references/COM10.txt",
        "references/LPT0.txt",
        "references/nul-output.txt",
        "references/ordinary name.txt",
        *_WINDOWS_SAFE_NEAR_MISSES,
    ]
    for relative in ordinary:
        path = skill.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("synthetic\n", encoding="utf-8")

    validated = validate_repository(tmp_path)
    result = package_skills(tmp_path, tmp_path / "out")[0]

    assert [relative for relative, _ in validated[0].members] == ["SKILL.md", *sorted(ordinary)]
    with zipfile.ZipFile(result.path) as archive:
        assert archive.namelist() == ["SKILL.md", *sorted(ordinary)]


def test_packages_larger_than_10_mib_are_rejected_before_output_creation(tmp_path):
    skill = make_skill(tmp_path)
    (skill / "references").mkdir()
    with (skill / "references" / "large.bin").open("wb") as stream:
        stream.truncate(MAX_PACKAGE_BYTES + 1)

    errors = validation_errors(tmp_path)
    assert len(errors) == 1
    assert "package exceeds 10 MiB" in errors[0]
    with pytest.raises(ValidationError):
        package_skills(tmp_path, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_stale_nonempty_output_directory_is_rejected_without_changes(tmp_path):
    make_skill(tmp_path)
    output = tmp_path / "out"
    output.mkdir()
    stale = output / "stale.zip"
    stale.write_bytes(b"do not reuse")

    with pytest.raises(ValidationError) as caught:
        package_skills(tmp_path, output)
    assert caught.value.errors == ("output directory must be absent or empty: " + str(output),)
    assert stale.read_bytes() == b"do not reuse"


def test_existing_empty_output_directory_is_accepted(tmp_path):
    make_skill(tmp_path)
    output = tmp_path / "out"
    output.mkdir()
    assert package_skills(tmp_path, output)[0].path.parent == output


def test_all_selected_skills_are_validated_before_any_archive_is_written(tmp_path):
    make_skill(tmp_path, "kubetee-alpha")
    make_skill(
        tmp_path,
        "kubetee-beta",
        metadata=frontmatter("kubetee-beta", license="Apache-2.0"),
    )

    package_skills(tmp_path, tmp_path / "out", "kubetee-alpha")
    assert (tmp_path / "out" / "kubetee-alpha.zip").exists()

    other_output = tmp_path / "other-out"
    with pytest.raises(ValidationError):
        package_skills(tmp_path, other_output)
    assert not other_output.exists()


def test_cli_reports_bad_input_without_traceback_and_packages_with_hash(tmp_path):
    make_skill(tmp_path, metadata=frontmatter(license="Apache-2.0"))
    script = Path(__file__).resolve().parents[1] / "scripts" / "skill_tools.py"
    invalid = subprocess.run(
        [sys.executable, str(script), "validate", str(tmp_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert invalid.returncode == 2
    assert "license must be exactly 'PolyForm-Shield-1.0.0'" in invalid.stderr
    assert "Traceback" not in invalid.stderr

    make_skill(tmp_path, "kubetee-valid", metadata=frontmatter("kubetee-valid"))
    packaged = subprocess.run(
        [
            sys.executable,
            str(script),
            "package",
            str(tmp_path),
            str(tmp_path / "out"),
            "--skill",
            "kubetee-valid",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert packaged.returncode == 0, packaged.stderr
    archive = tmp_path / "out" / "kubetee-valid.zip"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert packaged.stdout.strip() == f"{archive}  {digest}"
    assert "Traceback" not in packaged.stderr


def test_every_package_carries_the_required_notice_and_the_licence_url():
    """PolyForm Shield: recipients get the Required Notice line and the terms' URL.

    A package reaches clients without the repository LICENSE, so its SKILL.md
    carries both.
    """

    root = Path(__file__).resolve().parents[1]
    licence = (root / "LICENSE").read_text(encoding="utf-8")
    notice = licence.splitlines()[0]
    assert notice.startswith("Required Notice: ")
    packages = sorted((root / "skills").glob("*/SKILL.md"))
    assert len(packages) == 7
    for document in packages:
        lines = document.read_text(encoding="utf-8").splitlines()
        assert notice in lines, document
        assert "<https://polyformproject.org/licenses/shield/1.0.0>." in lines, document
