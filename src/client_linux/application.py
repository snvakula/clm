"""Synchronise certificates from CLM and run local update hooks."""

import hashlib
import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .certificate import (
    MAX_FILE,
    PEMS,
    json_bytes,
    parse_manifest,
    read_material,
    unpack_bundle,
    utc,
    validate,
)
from .config import load_config, user_name
from .filesystem import read_regular, write_atomic
from .generations import Generations
from .hooks import hook_paths, run_hook
from .logging import progress
from .remote import Remote


class Client:
    def __init__(self, root: Path, logger: logging.Logger, *, trust: Path | None = None) -> None:
        self.root = root
        self.trust = trust
        self.logger = logger
        self.files = Generations(root / "certificates")
        self.state_file = root / "data/state.json"
        self.config_file = root / "config/client.yaml"
        self.hooks = root / "config/hooks.d"

    def state(self) -> dict:
        try:
            data = read_regular(self.state_file, 4 * 1024 * 1024, private=True)
        except FileNotFoundError:
            return {"certificates": {}, "pending": None, "last_update": None, "last_error": None}
        value = json.loads(data)
        if not isinstance(value, dict) or not isinstance(value.get("certificates"), dict):
            raise ValueError("Invalid local certificate state")
        return value

    def save(self, state: dict) -> None:
        write_atomic(self.state_file, json_bytes(state))

    def configured_name(self) -> str | None:
        try:
            return user_name(load_config(self.config_file))
        except (OSError, ValueError):
            return None

    def remote(self) -> Remote:
        settings = load_config(self.config_file)
        server, token = settings.get("server"), settings.get("token")
        name = user_name(settings)
        timeout = settings.get("request_timeout", 20)
        if set(settings) - {"server", "user", "token", "request_timeout"}:
            raise ValueError("Unexpected setting in client.yaml")
        if not isinstance(server, str) or not server:
            raise ValueError("Set the CLM server URL in client.yaml")
        if name is None:
            raise ValueError("Set a valid user name in the user field of client.yaml")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            raise ValueError("Set a valid user token in client.yaml")
        if type(timeout) is not int or not 1 <= timeout <= 120:
            raise ValueError("Invalid client request timeout")
        return Remote(server, name, token, timeout=timeout)

    def _rollback(self, state: dict) -> None:
        pending = state["pending"]
        progress(self.logger, "Restoring the previous certificate state")
        if pending["switching"]:
            for identifier, change in pending["changes"].items():
                if "original" in change:
                    self.files.exchange(
                        identifier, change["new"], change["original"], rollback=True
                    )
                row = state["certificates"].get(identifier)
                if row and change["old"] is not None and change["old"] != row["version"]:
                    row["fallback"] = change["old"]
                if self.files.current(identifier, missing_ok=True) != change["old"]:
                    self.files.activate(identifier, change["old"])
        attempted = pending.get("attempted_hooks", [])
        if attempted:
            paths = {path.name: path for path in hook_paths(self.hooks)}
            failures = []
            for name in attempted:
                if name in paths:
                    try:
                        run_hook(self.root, paths[name], "rollback", pending["updated"])
                    except ValueError as error:
                        failures.append(str(error))
            if failures:
                raise ValueError("; ".join(failures))
        for identifier in pending["changes"]:
            row = state["certificates"].get(identifier) or {}
            self.files.clean(identifier, {row.get("version"), row.get("previous")})
        state["pending"] = None
        self.save(state)
        self.logger.warning("Restored previous certificate state")

    def recover(self, state: dict) -> None:
        if state["pending"]:
            try:
                self._rollback(state)
            except (OSError, ValueError):
                raise ValueError(
                    f"Rollback requires recovery using {self.state_file} and {self.files.root}"
                ) from None
        for identifier, row in state["certificates"].items():
            current = self.files.current(identifier, missing_ok=True)
            if current is not None and current != row.get("fallback", row["version"]):
                raise ValueError(f"Local repository generation differs from state for {identifier}")
            self.files.clean(identifier, {row["version"], row["previous"]})

    def inspect(self, state: dict, identifier: str) -> dict[str, Any]:
        row = state["certificates"].get(identifier)
        if row is None:
            raise ValueError("Certificate is not installed")
        live = self.files.base(identifier) / "current"
        directory = self.files.directory(identifier, row["version"])
        manifest = parse_manifest(
            read_regular(directory / "manifest.json", MAX_FILE, private=True), identifier
        )
        if self._local(identifier, row["version"])[0] != manifest:
            raise ValueError("Installed certificate does not match the manifest")
        return {
            **manifest,
            "certificate_path": str(live / "fullchain.pem"),
            "private_key_path": str(live / "privkey.pem"),
        }

    def _local(self, identifier: str, version: int) -> tuple[dict | None, dict[str, bytes]]:
        directory = self.files.directory(identifier, version)
        if directory.is_symlink():
            raise ValueError("Unsafe certificate generation")
        try:
            files = read_material(directory)
            return validate(identifier, version, files, self.root / "run", self.trust), files
        except (OSError, ValueError):
            return None, {}

    def _download(self, remote: Remote, identifier: str, incoming: dict) -> dict[str, bytes]:
        number = incoming["version"]
        progress(self.logger, "Downloading generation %s for %s", number, identifier)
        archive = unpack_bundle(remote.bundle(identifier, number))
        bundled = parse_manifest(archive["manifest.json"], identifier)
        material = {name: archive[name] for name in PEMS}
        progress(self.logger, "Validating the certificate and key for %s", identifier)
        verified = validate(identifier, number, material, self.root / "run", self.trust)
        if verified != bundled or bundled != incoming:
            raise ValueError(f"Certificate bundle does not match its manifest for {identifier}")
        return archive

    def update(self, state: dict) -> tuple[int, int]:
        self.recover(state)
        pending = {"switching": False, "changes": {}, "updated": [], "attempted_hooks": []}
        registrations = dict(state["certificates"])
        try:
            remote = self.remote()
            progress(self.logger, "Fetching all assigned certificates from the CLM server")
            identifiers = remote.available()
            for identifier in identifiers:
                row = registrations.get(identifier)
                progress(self.logger, "Checking the current generation of %s", identifier)
                incoming = remote.manifest(identifier)
                number = incoming["version"]
                digest = hashlib.sha256(json_bytes(incoming)).hexdigest()
                active = self.files.current(identifier, missing_ok=True)
                directory = self.files.directory(identifier, number)
                if row is None and active is not None:
                    # A lost state file must never turn an installed certificate into
                    # an uncommitted first install that rollback would prune.
                    existing, _ = self._local(identifier, active)
                    if existing != incoming:
                        raise ValueError(f"Restore the missing client state for {identifier}")
                    row = {"version": active, "previous": None, "manifest_sha256": digest}
                    state["certificates"][identifier] = row
                if row is None and (directory.exists() or directory.is_symlink()):
                    raise ValueError(f"Untracked certificate generation for {identifier}")
                old = row["version"] if row else None
                if old and number < old:
                    raise ValueError(f"Server reported an older generation for {identifier}")
                local, files = self._local(identifier, old) if old else (None, {})
                change = {"old": active, "new": number}
                if old == number:
                    try:
                        saved = parse_manifest(
                            read_regular(directory / "manifest.json", MAX_FILE, private=True),
                            identifier,
                        )
                    except (OSError, ValueError):
                        saved = None
                    # Pre-2.1 state has no digest. Use the existing validated material
                    # and manifest to distinguish a repair from a changed server version.
                    if row.get("manifest_sha256", digest) != digest or (
                        "manifest_sha256" not in row
                        and local
                        and local != incoming
                        and saved != incoming
                    ):
                        raise ValueError(f"Server changed an immutable generation for {identifier}")
                    if local == incoming and saved == incoming and active == number:
                        registrations[identifier] = {**row, "manifest_sha256": digest}
                        progress(self.logger, "%s is already at generation %s", identifier, number)
                        continue
                    change["original"] = directory.lstat().st_ino if directory.exists() else None
                if local and {**local, "version": number} == incoming:
                    archive = {**files, "manifest.json": json_bytes(incoming)}
                    if active != old:
                        pending["updated"].append(identifier)
                else:
                    archive = self._download(remote, identifier, incoming)
                    pending["updated"].append(identifier)
                if (
                    row
                    and not local
                    and row["previous"]
                    and self._local(identifier, row["previous"])[0]
                ):
                    # Restore the last usable generation if the active copy was damaged.
                    change["old"] = row["previous"]
                pending["changes"][identifier] = change
                state["pending"] = pending
                self.save(state)
                self.files.stage(identifier, number, archive, repair="original" in change)
                registrations[identifier] = {
                    "version": number,
                    "previous": row["previous"] if old == number else change["old"],
                    "manifest_sha256": digest,
                }

            if pending["changes"]:
                pending["switching"] = True
                self.save(state)
                for identifier, change in pending["changes"].items():
                    progress(
                        self.logger, "Activating generation %s for %s", change["new"], identifier
                    )
                    if "original" in change:
                        self.files.exchange(
                            identifier, change["new"], change["original"], rollback=False
                        )
                    self.files.activate(identifier, change["new"])
            if pending["updated"]:
                for hook in hook_paths(self.root / "config/validate.d"):
                    progress(self.logger, "Validating service configuration with %s", hook.name)
                    run_hook(self.root, hook, "validate", pending["updated"])
                for hook in hook_paths(self.hooks):
                    progress(self.logger, "Running certificate hook %s", hook.name)
                    pending["attempted_hooks"].append(hook.name)
                    self.save(state)
                    run_hook(self.root, hook, "updated", pending["updated"])
            completed = {
                **state,
                "pending": None,
                "certificates": registrations,
                "last_update": utc(datetime.now(UTC)),
                "last_error": None,
            }
            self.save(completed)
        except (OSError, ValueError) as exc:
            detail = str(exc) if type(exc) is ValueError else "Local certificate update I/O failed"
            durable = self.state()
            self.recover(durable)
            durable["last_error"] = detail
            state.update(durable)
            self.save(durable)
            raise ValueError(detail) from None
        state.update(completed)
        self.recover(state)
        return len(identifiers), len(pending["changes"])
