#!/usr/bin/env python3
"""Create local-test credentials exclusively; never replace existing credentials."""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import stat
import sys
from pathlib import Path


class UnsafeState(ValueError):
    pass


def checked_root(root: Path) -> Path:
    root = root.absolute()
    for parent in [root, *root.parents]:
        if parent.is_symlink():
            raise UnsafeState("configuration directory must not contain symlinks")
    if not root.is_dir():
        raise UnsafeState("configuration root does not exist")
    check_directory(root)
    return root


def check_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise UnsafeState("configuration parent must be an existing real directory")
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
        raise UnsafeState("configuration directory must be user-owned and not writable by others")


def check_private_file(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise UnsafeState("existing credential must be a regular, unlinked file")
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise UnsafeState("existing credential must be owned by this user with mode 0600")
    if info.st_size == 0:
        raise UnsafeState("empty existing credential: refusing to regenerate encryption keys")


def read_private(path: Path) -> str:
    check_private_file(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise UnsafeState("credential permissions changed during verification")
        return stream.read()


def values(content: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in content.splitlines():
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise UnsafeState("invalid credential file format")
        name, value = line.split("=", 1)
        if name in result:
            raise UnsafeState("duplicate credential field")
        result[name] = value
    return result


def validate_secret(content: str, field: str) -> None:
    value = values(content).get(field, "")
    if not value or "REPLACE_" in value:
        raise UnsafeState("missing generated credential")
    if field == "ENCRYPTION_KEY":
        if len(value.encode()) < 16:
            raise UnsafeState("encryption credential is too short")
    else:
        try:
            decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        except ValueError:
            decoded = b""
        if len(decoded) not in (16, 24, 32) and len(value.encode()) not in (16, 24, 32):
            raise UnsafeState("cookie credential has an unsupported AES key size")


def prepare(root: Path) -> list[str]:
    root = checked_root(root)
    plans: list[tuple[Path, str]] = []
    messages: list[str] = []
    for directory, name, field in (
        ("pocket-id", "pocket-id.env", "ENCRYPTION_KEY"),
        ("oauth2-proxy", "oauth2-proxy.env", "OAUTH2_PROXY_COOKIE_SECRET"),
    ):
        parent = root / directory
        check_directory(parent)
        target = parent / name
        if os.path.lexists(target):
            validate_secret(read_private(target), field)
            messages.append(f"UNCHANGED: {directory}/{name}")
            continue
        # Losing the Pocket ID key must never silently orphan an existing database.
        data = root / "data" / "pocket-id"
        if (
            field == "ENCRYPTION_KEY"
            and os.path.lexists(data)
            and (data.is_symlink() or not data.is_dir() or any(data.iterdir()))
        ):
            raise UnsafeState("Pocket ID data exists but its key is missing; restore the key first")
        template = parent / f"{name}.example"
        if template.is_symlink() or not template.is_file():
            raise UnsafeState("credential template is missing or is a symlink")
        lines = template.read_text(encoding="utf-8").splitlines()
        matches = [i for i, line in enumerate(lines) if line.startswith(field + "=")]
        if len(matches) != 1:
            raise UnsafeState("template must contain exactly one generated field")
        # URL-safe base64, including padding: official OAuth2 Proxy 32-byte method.
        key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        lines[matches[0]] = field + "=" + key
        content = "\n".join(lines) + "\n"
        validate_secret(content, field)
        plans.append((target, content))
    # All preflight checks above run before creating either file.
    for target, content in plans:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        messages.append(f"CREATED: {target.parent.name}/{target.name}")
    return messages


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).absolute().parent.parent)
    args = parser.parse_args()
    try:
        for message in prepare(args.root):
            print(message)
        print("Local-test credentials only. No account or passkey was registered.")
        return 0
    except (UnsafeState, OSError, UnicodeError) as error:
        # Never print file contents, credential values or exception representations containing them.
        print(f"Refused credential generation: {str(error).splitlines()[0]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
