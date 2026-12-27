"""Local, recoverable deployment of the server's own Nginx certificate."""

import json
import os
import subprocess
from pathlib import Path

from .certificate import MAX_FILE, json_bytes, read_material, validate
from .config import load_config
from .filesystem import read_regular, sync_directory, write_atomic
from .generations import Generations
from .identity import normalise_identifier
from .repository import Repository


def hostname(root: Path) -> str | None:
    path = root / "config/clm.yaml"
    if not path.exists():
        return None
    settings = load_config(path)
    if "server_tls" not in settings:
        return None
    name = normalise_identifier(settings["server_tls"])
    if name.startswith("*."):
        raise ValueError("server_tls must be an exact hostname")
    return name


def systemctl(*args: str) -> None:
    try:
        subprocess.run(
            ["/usr/bin/systemctl", *args],
            check=True,
            timeout=120,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"Nginx operation failed: {' '.join(args)}") from None


class ServerTLS(Generations):
    """One stable Nginx path independent of the API and repository pruning."""

    def __init__(self, repo: Repository) -> None:
        super().__init__(repo.root / "tls")
        self.repo = repo
        self.journal = self.root / "pending.json"
        self.root.mkdir(mode=0o700, exist_ok=True)
        info = self.root.lstat()
        if (
            self.root.is_symlink()
            or (self.root / "versions").is_symlink()
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Unsafe server TLS directory")

    def base(self, identifier: str) -> Path:
        return self.root

    def recover(self, identifier: str) -> None:
        if self.journal.exists():
            pending = json.loads(read_regular(self.journal, 4096, private=True))
            if (
                not isinstance(pending, dict)
                or set(pending) != {"old", "reloading"}
                or pending["old"] not in (None, 1, 2)
                or type(pending["reloading"]) is not bool
            ):
                raise ValueError("Invalid server TLS deployment journal")
            old = pending["old"]
            self.activate(identifier, old)
            if old is not None and pending["reloading"]:
                systemctl("start", "clm-nginx-check.service")
                systemctl("reload-or-restart", "nginx.service")
            self.journal.unlink()
            sync_directory(self.root)

    def deploy(self, identifier: str, version: int) -> None:
        # The caller holds the server operation lock throughout.
        source = self.repo.files.directory(identifier, version)
        material = read_material(source)
        manifest = validate(identifier, version, material, self.repo.root / "run", self.repo.trust)
        if manifest != self.repo.manifest(identifier, version)[1]:
            raise ValueError("Server TLS material differs from its published manifest")
        try:
            old = self.current(identifier)
        except ValueError:
            old = None
        self.clean(identifier, {old})
        if old is not None:
            directory = self.directory(identifier, old)
            try:
                if all(
                    read_regular(directory / name, MAX_FILE, private=True) == data
                    for name, data in material.items()
                ):
                    return
            except (OSError, ValueError):
                pass
        slot = 2 if old == 1 else 1
        self.stage(identifier, slot, {**material, "manifest.json": json_bytes(manifest)})
        try:
            write_atomic(self.journal, json_bytes({"old": old, "reloading": False}))
            self.activate(identifier, slot)
            systemctl("start", "clm-nginx-check.service")
            write_atomic(self.journal, json_bytes({"old": old, "reloading": True}))
            systemctl("reload-or-restart", "nginx.service")
            self.journal.unlink()
        except (OSError, ValueError):
            self.recover(identifier)
            self.clean(identifier, {old})
            raise
        sync_directory(self.root)
        self.clean(identifier, {slot})
