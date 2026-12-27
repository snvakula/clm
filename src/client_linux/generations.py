"""Immutable certificate generations and atomic current links."""

import ctypes
import os
import re
import shutil
import tempfile
from pathlib import Path

from .certificate import FILES
from .filesystem import sync_directory, write_atomic
from .identity import storage_path


class Generations:
    def __init__(self, root: Path) -> None:
        self.root = root

    def base(self, identifier: str) -> Path:
        return self.root.joinpath(*storage_path(identifier))

    def directory(self, identifier: str, version: int) -> Path:
        return self.base(identifier) / "versions" / f"{version:06d}"

    def _mkdir(self, path: Path) -> None:
        if path == self.root:
            return
        self._mkdir(path.parent)
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            if path.is_symlink() or not path.is_dir():
                raise
        else:
            path.chmod(0o700)
            sync_directory(path.parent)

    def stage(
        self, identifier: str, version: int, files: dict[str, bytes], *, repair: bool = False
    ) -> None:
        if set(files) != set(FILES):
            raise ValueError("Unexpected generation files")
        target = self.directory(identifier, version)
        if repair:
            target = target.with_name(".repair")
        self._mkdir(target.parent)
        temporary = Path(tempfile.mkdtemp(prefix=".stage-", dir=target.parent))
        try:
            for name, data in files.items():
                write_atomic(temporary / name, data)
            if target.exists():
                raise FileExistsError("Certificate generation already exists")
            os.rename(temporary, target)
            sync_directory(target.parent)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)

    def exchange(
        self, identifier: str, version: int, original: int | None, *, rollback: bool
    ) -> None:
        """Atomically exchange complete directories, even when current points at one."""
        target = self.directory(identifier, version)
        backup = target.with_name(".repair")
        if original is None:
            # A dangling current symlink must not become live during staging.
            if rollback:
                if target.exists():
                    os.rename(target, backup)
            else:
                os.rename(backup, target)
            sync_directory(target.parent)
            return
        if rollback and target.lstat().st_ino == original:
            return
        if (backup if rollback else target).lstat().st_ino != original:
            raise ValueError("Repair journal conflicts with the local generation")
        # Linux renameat2(AT_FDCWD, ..., RENAME_EXCHANGE) has no os wrapper.
        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        if rename is None or rename(-100, os.fsencode(target), -100, os.fsencode(backup), 2):
            raise ValueError("Filesystem does not support atomic certificate repair")
        sync_directory(target.parent)

    def current(self, identifier: str, *, missing_ok: bool = False) -> int | None:
        base = self.base(identifier)
        directory = self.root
        if directory.is_symlink():
            raise ValueError("Unsafe certificate directory")
        for part in (*base.relative_to(self.root).parts, "versions"):
            directory /= part
            if directory.is_symlink():
                raise ValueError("Unsafe certificate directory")
        try:
            link = os.readlink(self.base(identifier) / "current")
        except FileNotFoundError:
            return None
        if not re.fullmatch(r"versions/[0-9]{6,19}", link):
            raise ValueError("Invalid current generation link")
        version = int(link.split("/")[1])
        if link != f"versions/{version:06d}" or not 0 < version < 2**63:
            raise ValueError("Invalid current generation link")
        directory = self.directory(identifier, version)
        if missing_ok and not directory.is_symlink() and not directory.exists():
            return None
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("Current certificate generation is missing")
        return version

    def activate(self, identifier: str, version: int | None) -> None:
        base = self.base(identifier)
        if version is None:
            (base / "current").unlink(missing_ok=True)
        else:
            target = self.directory(identifier, version)
            if target.is_symlink() or not target.is_dir():
                raise ValueError("Certificate generation is missing")
            link = base / ".next"
            link.unlink(missing_ok=True)
            link.symlink_to(target.relative_to(base))
            os.replace(link, base / "current")
        sync_directory(base)

    def clean(self, identifier: str, keep: set[int | None]) -> None:
        versions = self.base(identifier) / "versions"
        if versions.is_symlink():
            raise ValueError("Unsafe versions directory")
        if versions.is_dir():
            for path in versions.iterdir():
                if (
                    path.name == ".repair"
                    or path.name.startswith(".stage-")
                    or (
                        path.name.isascii() and path.name.isdecimal() and int(path.name) not in keep
                    )
                ):
                    shutil.rmtree(path)
            sync_directory(versions)
