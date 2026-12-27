"""Execute trusted local certificate update hooks."""

import os
import signal
import stat
import subprocess
from pathlib import Path


def hook_paths(directory: Path) -> list[Path]:
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return []
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("The hook directory must be owned by the client user and protected")
    result = []
    for path in sorted(directory.iterdir()):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & stat.S_IXUSR:
            continue
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError(f"Unsafe ownership or permissions on hook {path.name}")
        result.append(path)
    return result


def run_hook(root: Path, path: Path, event: str, identifiers: list[str]) -> None:
    try:
        with subprocess.Popen(
            [str(path)],
            cwd=root,
            env={
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "CLM_CLIENT_ROOT": str(root),
                "CLM_HOOK_EVENT": event,
                "CLM_UPDATED_CERTIFICATES": "\n".join(identifiers),
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            umask=0o077,
        ) as process:
            try:
                result = process.wait(timeout=120)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise
            if result:
                raise ValueError(f"Certificate hook {path.name} failed during {event}")
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"Certificate hook {path.name} failed during {event}") from None
