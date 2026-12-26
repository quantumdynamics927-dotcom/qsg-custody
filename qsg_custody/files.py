"""File and folder custody: deterministic archives and the v3 envelope.

Folders are encrypted as a single v3 artifact whose plaintext is the ASCII
header ``QSG-CUSTODY-DIR-V1\\n`` followed by a deterministic PAX tar. Files are
encrypted unchanged with the existing v3 hybrid envelope.

The tar is deterministic: entries are ordered by relative POSIX path, timestamps
are zero, ownership is anonymous, user/group names are empty, and permission
bits are normalized (``0o644`` for files, ``0o755`` for directories). Encrypting
the same content twice therefore produces the same plaintext tar.

Archives are treated as untrusted input. Absolute paths, ``..`` components,
backslashes, symbolic links, hard links, devices, and FIFOs are rejected both
when reading and when extracting, and extraction never writes outside the
destination directory.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .crypto import HybridEncryptedArtifact, VaultPublicKeys

DIR_MAGIC = b"QSG-CUSTODY-DIR-V1\n"
DIR_SUFFIX = ".dir.enc.json"
FILE_SUFFIX = ".enc.json"
FILE_MODE = 0o644
DIR_MODE = 0o755

# AES-GCM accepts at most 2**39 - 256 bits of plaintext per (key, nonce).
MAX_PLAINTEXT_BYTES = ((1 << 39) - 256) // 8

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")


class CustodyPathError(ValueError):
    """Raised when an input path or archive member is unsafe or unsupported."""


@dataclass(frozen=True)
class PathEntry:
    """One file or directory found under a custody source path."""

    relative_path: str
    path: Path
    is_dir: bool


@dataclass(frozen=True)
class ArchiveEntry:
    """One tar entry; ``data`` is ``None`` for a directory."""

    name: str
    data: bytes | None
    mode: int = FILE_MODE


@dataclass(frozen=True)
class ArchiveMember:
    """One validated tar member read back from untrusted bytes."""

    name: str
    data: bytes | None


def validate_relative_name(name: str) -> str:
    """Return ``name`` if it is a safe relative POSIX path, else raise."""
    if not isinstance(name, str) or not name:
        raise CustodyPathError("archive member name must be a non-empty string")
    if "\x00" in name:
        raise CustodyPathError("archive member name contains a NUL byte")
    if name.startswith("/") or name.startswith("\\"):
        raise CustodyPathError(f"absolute path is not allowed: {name!r}")
    if _DRIVE_PREFIX.match(name):
        raise CustodyPathError(f"drive-qualified path is not allowed: {name!r}")
    if "\\" in name:
        raise CustodyPathError(f"backslash is not allowed in a path: {name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CustodyPathError(f"path escapes or is not normalized: {name!r}")
    return name


def collect_path_entries(root: Path) -> list[PathEntry]:
    """List every file and directory under ``root`` in deterministic order.

    Symbolic links and special files anywhere in the tree are rejected.
    """
    root = Path(root)
    if root.is_symlink():
        raise CustodyPathError(f"symbolic links are not supported: {root.name}")
    if not root.exists():
        raise CustodyPathError(f"path does not exist: {root}")
    if root.is_file():
        return [PathEntry(root.name, root, False)]
    if not root.is_dir():
        raise CustodyPathError(f"unsupported file type: {root}")

    entries: list[PathEntry] = []
    _walk(root, "", entries)
    entries.sort(key=lambda entry: entry.relative_path)
    return entries


def _walk(directory: Path, prefix: str, out: list[PathEntry]) -> None:
    try:
        with os.scandir(directory) as iterator:
            children = sorted(iterator, key=lambda item: item.name)
    except OSError as exc:
        raise CustodyPathError(f"cannot read directory: {directory.name}") from exc

    for child in children:
        relative = f"{prefix}{child.name}"
        validate_relative_name(relative)
        if child.is_symlink():
            raise CustodyPathError(
                f"symbolic links are not supported: {relative}"
            )
        if child.is_dir(follow_symlinks=False):
            out.append(PathEntry(relative, Path(child.path), True))
            _walk(Path(child.path), relative + "/", out)
        elif child.is_file(follow_symlinks=False):
            out.append(PathEntry(relative, Path(child.path), False))
        else:
            raise CustodyPathError(f"unsupported file type: {relative}")


def build_tar(entries: Sequence[ArchiveEntry]) -> bytes:
    """Serialize ``entries`` as a deterministic PAX tar.

    Entries are written in the order given; callers must sort them by name.
    """
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer,
        mode="w",
        format=tarfile.PAX_FORMAT,
        encoding="utf-8",
        errors="strict",
    ) as archive:
        for entry in entries:
            is_dir = entry.data is None
            name = entry.name + "/" if is_dir else entry.name
            info = tarfile.TarInfo(name)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = DIR_MODE if is_dir else entry.mode
            if is_dir:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = len(entry.data or b"")
                archive.addfile(info, io.BytesIO(entry.data or b""))
    return buffer.getvalue()


def read_tar(blob: bytes) -> list[ArchiveMember]:
    """Parse an untrusted uncompressed tar, rejecting unsafe members."""
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as archive:
            members: list[ArchiveMember] = []
            seen: set[str] = set()
            for member in archive.getmembers():
                if member.isdir():
                    name = member.name.rstrip("/")
                    validate_relative_name(name)
                    _check_duplicate(seen, name)
                    members.append(ArchiveMember(name, None))
                elif member.isreg():
                    name = member.name
                    validate_relative_name(name)
                    _check_duplicate(seen, name)
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        raise CustodyPathError(f"cannot read archive member: {name}")
                    data = extracted.read()
                    if len(data) != member.size:
                        raise CustodyPathError(
                            f"archive member size mismatch: {name}"
                        )
                    members.append(ArchiveMember(name, data))
                else:
                    raise CustodyPathError(
                        f"unsupported archive member type: {member.name!r}"
                    )
            return members
    except CustodyPathError:
        raise
    except (tarfile.TarError, OSError) as exc:
        raise CustodyPathError(f"archive is malformed: {exc}") from exc


def _check_duplicate(seen: set[str], name: str) -> None:
    if name in seen:
        raise CustodyPathError(f"duplicate archive member: {name!r}")
    seen.add(name)


def is_directory_payload(plaintext: bytes) -> bool:
    """Return True when decrypted plaintext carries the directory header."""
    return plaintext.startswith(DIR_MAGIC)


def directory_plaintext(root: Path) -> tuple[bytes, list[PathEntry]]:
    """Build the deterministic plaintext for a directory tree."""
    entries = collect_path_entries(root)
    if not any(not entry.is_dir for entry in entries):
        raise CustodyPathError(
            f"directory has no files to encrypt: {root.name}"
        )
    archive_entries: list[ArchiveEntry] = []
    total = len(DIR_MAGIC)
    for entry in entries:
        if entry.is_dir:
            archive_entries.append(ArchiveEntry(entry.relative_path, None))
            continue
        try:
            size = entry.path.stat().st_size
        except OSError as exc:
            raise CustodyPathError(
                f"cannot read file: {entry.relative_path}"
            ) from exc
        if size > MAX_PLAINTEXT_BYTES:
            raise CustodyPathError("folder exceeds the AES-GCM plaintext limit")
        try:
            data = entry.path.read_bytes()
        except OSError as exc:
            raise CustodyPathError(
                f"cannot read file: {entry.relative_path}"
            ) from exc
        total += len(data) + 512
        if total > MAX_PLAINTEXT_BYTES:
            raise CustodyPathError("folder exceeds the AES-GCM plaintext limit")
        archive_entries.append(ArchiveEntry(entry.relative_path, data))
    return DIR_MAGIC + build_tar(archive_entries), entries


def default_output_path(input_path: Path) -> Path:
    """Return the default artifact path for a file or folder."""
    input_path = Path(input_path)
    if input_path.is_dir():
        return input_path.with_name(input_path.name + DIR_SUFFIX)
    return input_path.with_name(input_path.name + FILE_SUFFIX)


def encrypt_path(
    input_path: Path,
    public_keys: VaultPublicKeys,
    *,
    pinned_fingerprint: str,
    output_path: Path | None = None,
) -> tuple[Path, HybridEncryptedArtifact, str]:
    """Encrypt a file or folder into a single v3 artifact.

    Returns ``(output_path, artifact, kind)`` where ``kind`` is ``"file"`` or
    ``"directory"``.
    """
    input_path = Path(input_path)
    if input_path.is_symlink():
        raise CustodyPathError(f"symbolic links are not supported: {input_path.name}")
    if not input_path.exists():
        raise CustodyPathError(f"path does not exist: {input_path}")

    if input_path.is_file():
        try:
            size = input_path.stat().st_size
        except OSError as exc:
            raise CustodyPathError(f"cannot read file: {input_path.name}") from exc
        if size > MAX_PLAINTEXT_BYTES:
            raise CustodyPathError("file exceeds the AES-GCM plaintext limit")
        plaintext = input_path.read_bytes()
        kind = "file"
    elif input_path.is_dir():
        plaintext, _ = directory_plaintext(input_path)
        kind = "directory"
    else:
        raise CustodyPathError(f"unsupported file type: {input_path}")

    artifact = HybridEncryptedArtifact.encrypt(
        plaintext,
        public_keys,
        pinned_fingerprint=pinned_fingerprint,
    )
    if output_path is None:
        output_path = default_output_path(input_path)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(artifact.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path, artifact, kind


def default_extract_path(artifact_path: Path) -> Path:
    """Derive the extraction directory from ``<name>.dir.enc.json``."""
    artifact_path = Path(artifact_path)
    name = artifact_path.name
    if name.endswith(DIR_SUFFIX):
        base = name[: -len(DIR_SUFFIX)]
    elif name.endswith(".enc.json"):
        base = name[: -len(".enc.json")]
    else:
        base = artifact_path.stem
    return artifact_path.with_name(base)


def extract_directory(
    plaintext: bytes,
    destination: Path,
    *,
    force: bool = False,
) -> Path:
    """Extract a directory payload into ``destination``.

    The whole archive is validated before anything is written. Nothing is ever
    written outside ``destination``.
    """
    if not is_directory_payload(plaintext):
        raise CustodyPathError("plaintext is not a directory payload")
    members = read_tar(plaintext[len(DIR_MAGIC) :])
    if not any(member.data is not None for member in members):
        raise CustodyPathError("directory payload has no files")

    destination = Path(destination)
    if destination.exists() and not destination.is_dir():
        raise CustodyPathError("output path exists and is not a directory")
    if destination.is_dir() and any(destination.iterdir()) and not force:
        raise CustodyPathError(
            "output directory exists and is not empty; pass --force to overwrite"
        )

    root = destination.absolute()
    try:
        resolved_root = root.resolve()
    except OSError as exc:
        raise CustodyPathError(f"cannot resolve output directory: {exc}") from exc
    targets: list[tuple[ArchiveMember, Path]] = []
    for member in members:
        relative = PurePosixPath(member.name)
        target = resolved_root.joinpath(*relative.parts)
        try:
            resolved_target = target.resolve()
        except OSError as exc:
            raise CustodyPathError(f"cannot resolve archive member: {exc}") from exc
        if not resolved_target.is_relative_to(resolved_root):
            raise CustodyPathError(
                f"archive member escapes the destination: {member.name!r}"
            )
        targets.append((member, resolved_target))

    resolved_root.mkdir(parents=True, exist_ok=True)
    for member, target in targets:
        if member.data is None:
            if target.exists() and not target.is_dir():
                raise CustodyPathError(
                    f"cannot create directory over a file: {member.name!r}"
                )
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise CustodyPathError(
                    f"refusing to write through a symbolic link: {member.name!r}"
                )
            if target.exists() and not target.is_file():
                raise CustodyPathError(
                    f"cannot write file over a directory: {member.name!r}"
                )
            target.write_bytes(member.data)
    return destination


def file_bytes(plaintext: bytes) -> tuple[bytes, bool]:
    """Return ``(data, directory)`` for a decrypted plaintext."""
    if is_directory_payload(plaintext):
        return plaintext[len(DIR_MAGIC) :], True
    return plaintext, False


def sha256_hex(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()
