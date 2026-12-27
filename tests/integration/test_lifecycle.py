import errno
import io
import logging
import os
import threading
from pathlib import Path
from urllib.error import HTTPError

import pytest
from fastapi.testclient import TestClient

from client_linux.application import Client
from client_linux.remote import Remote
from server.certificate import MAX_FILE, parse_manifest
from server.identity import storage_id
from server.locking import publication_lock
from server.repository import Repository
from server.api import create_app
from server.route53 import Target
from server.service import Administration

DOMAIN = "git.example.com"
WILDCARD = "*.example.com"


class Engine:
    def __init__(self, root, material):
        self.root = root
        self.material = material
        self.route = self
        self.targets = {}
        self.exports = {}
        self.calls = []
        self.skip = False
        self.fail = False

    def discover(self, identifier):
        return self.targets.get(identifier, Target("first", "acme.example.com", "Z1"))

    def instance(self, account):
        path = self.root / "acme/instances" / account / "config"
        path.mkdir(parents=True, exist_ok=True)
        return path.parent

    def recover_dns(self):
        pass

    def obtain(self, target, identifier, algorithm, *, issue, force):
        self.calls.append((target, identifier, algorithm, issue, force))
        if self.fail:
            raise ValueError("Mock ACME operation failed")
        if self.skip:
            return False
        self.exports[target.account, identifier] = self.material(identifier)
        return True

    def export(self, target, identifier, algorithm):
        return self.exports[target.account, identifier]


@pytest.fixture
def server(tmp_path, pki, monkeypatch):
    trust, material = pki
    root = tmp_path / "server"
    for name in ("data/certificates", "run", "logs"):
        (root / name).mkdir(parents=True)
    lock = root / "run/publication.lock"
    lock.touch(mode=0o600)
    admin = Administration(root)
    admin.repo.trust = trust
    admin.db.initialise()
    engine = Engine(root, material)
    monkeypatch.setattr(admin, "engine", lambda: engine)
    return admin, engine, TestClient(create_app(root))


def headers(name, token):
    return {"X-CLM-User": name, "Authorization": f"Bearer {token}"}


def url(identifier, suffix):
    return f"/v1/certificates/{storage_id(identifier)}/{suffix}"


def test_protected_endpoints_require_a_matching_name_and_token(server):
    admin, _, http = server
    token = admin.user_change("git", "add")
    admin.user_change("other", "add")
    admin.user_change("git", "grant", DOMAIN)
    endpoints = [
        "/v1/user",
        "/v1/certificates",
        url(DOMAIN, "manifest"),
        url(DOMAIN, "versions/1/bundle"),
    ]
    for endpoint in endpoints:
        assert http.get(endpoint, headers=headers("git", token)).status_code == 200
        assert http.get(endpoint, headers=headers("other", token)).status_code == 401
    assert http.get("/v1/health").status_code == 200
    assert http.get("/v1/user", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    duplicate_name = [*headers("git", token).items(), ("X-CLM-User", "git")]
    assert http.get("/v1/user", headers=duplicate_name).status_code == 401
    assert http.get("/v1/user", headers=headers("git", "A" * 43)).status_code == 401
    assert http.get("/v1/user", headers=headers("Git", token)).status_code == 401
    assert http.get("/v1/client", headers=headers("git", token)).status_code == 404


def test_user_schema_upgrade_preserves_token_grants_and_leases(server):
    admin, _, http = server
    token = admin.user_change("git", "add")
    admin.user_change("git", "grant", DOMAIN)
    request = headers("git", token)
    assert http.get(url(DOMAIN, "manifest"), headers=request).status_code == 200
    with admin.db.connect(write=True) as connection:
        connection.execute("ALTER TABLE users RENAME TO clients")
        connection.execute("ALTER TABLE grants RENAME COLUMN user_id TO client_id")
        connection.execute("ALTER TABLE bundle_leases RENAME COLUMN user_id TO client_id")
        connection.execute("PRAGMA user_version=1")

    admin.db.initialise()
    admin.db.initialise()

    assert admin.db.one("PRAGMA user_version") == {"user_version": 2}
    assert admin.db.all("PRAGMA foreign_key_check") == []
    assert admin.db.one("SELECT version FROM bundle_leases") == {"version": 1}
    assert http.get("/v1/user", headers=request).json() == {"name": "git"}
    assert http.get(url(DOMAIN, "versions/1/bundle"), headers=request).status_code == 200


@pytest.mark.parametrize("code", [401, 502, 503])
def test_client_reports_http_status_and_operation_without_secrets(code, monkeypatch):
    remote = Remote("https://example.com", "git", "private-token")
    body = io.BytesIO(b"private-response")

    def reject(request, *, timeout):
        assert request.get_header("X-clm-user") == "git"
        assert request.get_header("Authorization") == "Bearer private-token"
        raise HTTPError(request.full_url, code, "private-reason", {}, body)

    monkeypatch.setattr(remote.opener, "open", reject)
    with pytest.raises(ValueError, match=rf"HTTP {code}, GET /v1/certificates") as error:
        remote.available()
    assert "private-" not in str(error.value)
    assert body.closed


def test_distribution_logs_local_failure_without_exposing_details(server, monkeypatch, caplog):
    admin, _, http = server
    token = admin.user_change("git", "add")
    admin.user_change("git", "grant", DOMAIN)

    def unreadable(*args):
        raise PermissionError(errno.EACCES, "private-failure", "/private/manifest.json")

    monkeypatch.setattr(Repository, "manifest", unreadable)
    response = http.get(url(DOMAIN, "manifest"), headers=headers("git", token))
    assert response.status_code == 503
    assert not response.content
    assert response.headers["cache-control"] == "no-store"
    assert "/v1/certificates/{api_id}/manifest (EACCES)" in caplog.text
    assert "private-failure" not in caplog.text
    assert token not in caplog.text


def test_issuance_reuse_rotation_authorisation_and_leases(server):
    admin, engine, http = server
    git, jira, kb = [admin.user_change(name, "add") for name in ("git", "jira", "kb")]
    assert len({git, jira, kb}) == 3
    admin.user_change("git", "grant", DOMAIN)
    admin.user_change("jira", "grant", WILDCARD)
    admin.user_change("kb", "grant", WILDCARD)
    assert len(engine.calls) == 2
    assert all(call[3] for call in engine.calls)
    assert (
        http.get(url(WILDCARD, "versions/1/bundle"), headers=headers("git", git)).status_code == 404
    )
    assert http.get("/v1/user", headers=headers("git", git)).json() == {"name": "git"}
    assert http.get("/v1/user?token=" + git).status_code == 401
    assert (
        http.get("/v1/certificates", headers=headers("jira", jira)).json()["certificates"][0][
            "certificate_id"
        ]
        == WILDCARD
    )
    first = http.get(url(WILDCARD, "manifest"), headers=headers("jira", jira))
    assert first.headers["cache-control"] == "no-store"
    assert http.get(url(WILDCARD, "versions/1/bundle"), headers=headers("jira", jira)).content == (
        http.get(url(WILDCARD, "versions/1/bundle"), headers=headers("kb", kb)).content
    )
    old = admin.repo.manifest(WILDCARD, 1)[1]
    engine.skip = True
    assert admin.obtain(WILDCARD, "renew") == 1
    assert engine.calls[-1][3:] == (False, False)
    engine.skip = False
    assert admin.obtain(WILDCARD, "rotate-key") == 2
    assert engine.calls[-1][3:] == (False, True)
    assert (
        old["files"]["privkey.pem"] != admin.repo.manifest(WILDCARD, 2)[1]["files"]["privkey.pem"]
    )
    assert (
        http.get(url(WILDCARD, "versions/1/bundle"), headers=headers("jira", jira)).status_code
        == 200
    )
    assert (
        http.get(url(WILDCARD, "versions/1/bundle"), headers=headers("kb", kb)).status_code == 404
    )
    admin.user_change("jira", "deny", WILDCARD)
    assert (
        http.get(url(WILDCARD, "versions/1/bundle"), headers=headers("jira", jira)).status_code
        == 404
    )
    admin.user_change("kb", "disable")
    assert http.get("/v1/user", headers=headers("kb", kb)).status_code == 401
    admin.user_change("kb", "enable")
    new_token = admin.user_change("kb", "rotate-token")
    assert http.get("/v1/user", headers=headers("kb", kb)).status_code == 401
    assert http.get("/v1/user", headers=headers("kb", new_token)).status_code == 200
    assert (
        http.get(
            "/v1/certificates/%2e%2e%2fconfig/manifest", headers=headers("kb", new_token)
        ).status_code
        == 404
    )
    assert http.post("/v1/health").status_code == 405
    generation = admin.repo.files.directory(WILDCARD, 2)
    owner = admin.repo.files.root.stat()
    for directory in (generation, generation.parent, admin.repo.files.base(WILDCARD)):
        info = directory.stat()
        assert info.st_mode & 0o7777 == 0o700
        assert (info.st_uid, info.st_gid) == (owner.st_uid, owner.st_gid)
    for path in generation.iterdir():
        info = path.stat()
        assert info.st_mode & 0o7777 == 0o600
        assert (info.st_uid, info.st_gid) == (owner.st_uid, owner.st_gid)
    assert git.encode() not in admin.db.path.read_bytes()


def test_migration_preserves_live_generation_and_recovers_interrupted_commit(server, monkeypatch):
    admin, engine, http = server
    token = admin.user_change("git", "add")
    admin.user_change("git", "grant", DOMAIN)
    engine.targets[DOMAIN] = Target("second", "acme.example.org", "Z2")
    engine.fail = True
    with pytest.raises(ValueError, match="Mock ACME"):
        admin.obtain(DOMAIN, "renew")
    assert admin.repo.certificate(DOMAIN)["account"] == "first"
    engine.fail = False

    original = admin.repo._complete

    def interrupted(entry):
        raise RuntimeError("Interrupted publication")

    monkeypatch.setattr(admin.repo, "_complete", interrupted)
    with pytest.raises(RuntimeError):
        admin.obtain(DOMAIN, "renew")
    assert admin.repo.certificate(DOMAIN)["account"] == "first"
    assert admin.repo.files.current(DOMAIN) == 2
    assert (
        http.get(url(DOMAIN, "versions/1/bundle"), headers=headers("git", token)).status_code == 200
    )
    monkeypatch.setattr(admin.repo, "_complete", original)
    with publication_lock(admin.repo.lock, write=True):
        admin.repo.reconcile()
    assert admin.repo.certificate(DOMAIN)["account"] == "second"
    assert admin.repo.certificate(DOMAIN)["zone"] == "Z2"
    assert (
        http.get(url(DOMAIN, "versions/2/bundle"), headers=headers("git", token)).status_code == 200
    )


def test_download_and_global_issuance_locks(server, monkeypatch):
    admin, engine, http = server
    token = admin.user_change("git", "add")
    admin.user_change("git", "grant", DOMAIN)
    started, release = threading.Event(), threading.Event()
    completed = []
    original = engine.obtain

    def delayed(*args, **kwargs):
        started.set()
        assert release.wait(5)
        return original(*args, **kwargs)

    monkeypatch.setattr(engine, "obtain", delayed)
    first = threading.Thread(target=lambda: completed.append(admin.obtain(DOMAIN, "renew")))
    first.start()
    assert started.wait(5)
    second = threading.Thread(target=lambda: completed.append(admin.obtain(WILDCARD, "issue")))
    second.start()
    second.join(timeout=0.05)
    assert second.is_alive()
    assert (
        http.get(url(DOMAIN, "versions/1/bundle"), headers=headers("git", token)).status_code == 200
    )
    release.set()
    first.join(5)
    second.join(5)
    assert sorted(completed) == [1, 2]


class TestRemote:
    __test__ = False

    def __init__(self, http, token):
        self.http = http
        self.headers = headers("git", token)
        self.downloads = 0
        self.fail = False
        self.modify = lambda payload: payload

    def available(self):
        if self.fail:
            raise ValueError("Server is unavailable")
        response = self.http.get("/v1/certificates", headers=self.headers)
        assert response.status_code == 200
        return sorted(entry["certificate_id"] for entry in response.json()["certificates"])

    def manifest(self, identifier):
        if self.fail:
            raise ValueError("Server is unavailable")
        response = self.http.get(url(identifier, "manifest"), headers=self.headers)
        assert response.status_code == 200
        return parse_manifest(response.content[:MAX_FILE], identifier)

    def bundle(self, identifier, version):
        self.downloads += 1
        response = self.http.get(
            url(identifier, f"versions/{version}/bundle"), headers=self.headers
        )
        assert response.status_code == 200
        return self.modify(response.content)


@pytest.fixture
def installed(tmp_path, pki, server, monkeypatch):
    admin, _, http = server
    token = admin.user_change("git", "add")
    admin.user_change("git", "grant", DOMAIN)
    root = tmp_path / "client"
    for name in ("config/hooks.d", "run", "data", "certificates"):
        (root / name).mkdir(parents=True)
    config = root / "config/client.yaml"
    config.write_text(f"server: https://clm.example.com\nuser: git\ntoken: '{token}'\n")
    config.chmod(0o600)
    client = Client(root, logging.getLogger("test-client"), trust=pki[0])
    remote = TestRemote(http, token)
    from client_linux import application

    def connect(server, name, supplied, *, timeout):
        assert server == "https://clm.example.com" and name == "git"
        assert supplied == token and timeout == 20
        return remote

    monkeypatch.setattr(application, "Remote", connect)
    state = client.state()
    previous_umask = os.umask(0o077)
    try:
        assert client.update(state) == (1, 1)
    finally:
        os.umask(previous_umask)
    return client, remote, state


def test_install_idempotency_update_and_unavailable_server(server, installed):
    admin, _, _ = server
    client, remote, state = installed
    info = client.inspect(state, DOMAIN)
    assert client.config_file.stat().st_mode & 0o777 == 0o600
    generation = client.files.directory(DOMAIN, 1)
    assert Path(info["private_key_path"]).resolve() == generation / "privkey.pem"
    for directory in (generation, generation.parent, client.files.base(DOMAIN)):
        assert directory.stat().st_mode & 0o777 == 0o700
    for path in generation.iterdir():
        assert path.stat().st_mode & 0o777 == 0o600
    client.update(state)
    assert remote.downloads == 1
    admin.obtain(DOMAIN, "renew")
    client.update(state)
    assert remote.downloads == 2
    assert client.inspect(state, DOMAIN)["version"] == 2
    assert client.inspect(state, DOMAIN)["certificate_path"] == info["certificate_path"]
    remote.fail = True
    with pytest.raises(ValueError, match="unavailable"):
        client.update(state)
    saved = client.state()
    assert saved["last_error"]
    assert client.files.current(DOMAIN) == 2
    assert not list((client.root / "run").iterdir())


def test_one_update_fetches_all_grants_and_only_runs_hooks_on_changes(server, installed):
    admin, _, _ = server
    client, remote, state = installed
    admin.user_change("git", "grant", WILDCARD)
    admin.obtain(DOMAIN, "renew")
    for name in ("90-second", "10-first"):
        hook = client.hooks / name
        hook.write_text(
            '#!/bin/sh\nprintf "%s|%s|%s\n" "${0##*/}" "$CLM_HOOK_EVENT" '
            '"$CLM_UPDATED_CERTIFICATES" >>"$CLM_CLIENT_ROOT/events"\n'
        )
        hook.chmod(0o700)
    assert client.update(state) == (2, 2)
    assert client.files.current(DOMAIN) == 2
    assert client.files.current(WILDCARD) == 1
    contents = (client.root / "events").read_text()
    assert contents.splitlines() == [
        "10-first|updated|*.example.com",
        DOMAIN,
        "90-second|updated|*.example.com",
        DOMAIN,
    ]
    assert client.update(state) == (2, 0)
    assert remote.downloads == 3
    assert (client.root / "events").read_text() == contents
    admin.user_change("git", "deny", WILDCARD)
    assert client.update(state) == (1, 0)
    assert client.files.current(WILDCARD) == 1


def test_hook_failure_restores_previous_certificate(server, installed):
    admin, _, _ = server
    client, _, state = installed
    admin.obtain(DOMAIN, "renew")
    hook = client.hooks / "test-hook"
    hook.write_text(
        '#!/bin/sh\nprintf "%s\n" "$CLM_HOOK_EVENT" >>"$CLM_CLIENT_ROOT/events"\n'
        '[ "$CLM_HOOK_EVENT" = rollback ]\n'
    )
    hook.chmod(0o700)
    with pytest.raises(ValueError, match="test-hook failed during updated"):
        client.update(state)
    assert client.files.current(DOMAIN) == 1
    assert client.state()["pending"] is None
    assert not client.files.directory(DOMAIN, 2).exists()
    assert (client.root / "events").read_text().splitlines() == ["updated", "rollback"]


def test_failed_download_prevents_partial_batch_activation(server, installed):
    admin, _, _ = server
    client, remote, state = installed
    admin.user_change("git", "grant", WILDCARD)
    admin.obtain(DOMAIN, "renew")
    count = 0

    def modify(payload):
        nonlocal count
        count += 1
        return payload if count == 1 else b"invalid bundle"

    remote.modify = modify
    with pytest.raises(ValueError, match="Invalid certificate bundle"):
        client.update(state)
    assert count == 2
    assert client.files.current(DOMAIN) == 1
    assert client.files.current(WILDCARD) is None
    assert not client.files.directory(WILDCARD, 1).exists()
    assert client.state()["pending"] is None


def test_client_recovers_killed_update(installed):
    client, _, state = installed
    state["pending"] = {
        "switching": True,
        "changes": {
            DOMAIN: {"old": 1, "new": 2, "services": ["nginx"]},
        },
    }
    from server.certificate import FILES

    version = client.files.directory(DOMAIN, 1)
    client.files.stage(DOMAIN, 2, {name: (version / name).read_bytes() for name in FILES})
    client.save(state)
    client.files.activate(DOMAIN, 2)
    client.recover(client.state())
    assert client.files.current(DOMAIN) == 1
    assert not client.files.directory(DOMAIN, 2).exists()


def test_same_account_change_restores_engine_state(server, monkeypatch):
    admin, engine, _ = server
    admin.obtain(DOMAIN, "issue")
    state = engine.instance("first")
    (state / "certificates").mkdir()
    (state / "work").mkdir()
    account_key = state / "config/mock-account.key"
    account_key.write_text("original account key")
    account_key.chmod(0o600)
    original = engine.obtain

    def damaged(*args, **kwargs):
        account_key.write_text("partially written state")
        raise ValueError("Interrupted engine migration")

    monkeypatch.setattr(engine, "obtain", damaged)
    engine.targets[DOMAIN] = Target("first", "other.example.com", "Z2")
    with pytest.raises(ValueError, match="Interrupted engine migration"):
        admin.obtain(DOMAIN, "renew")
    assert account_key.read_text() == "original account key"
    assert admin.repo.certificate(DOMAIN)["zone"] == "Z1"
    assert admin.repo.files.current(DOMAIN) == 1
    monkeypatch.setattr(engine, "obtain", original)
    assert admin.obtain(DOMAIN, "renew") == 2
    assert admin.repo.certificate(DOMAIN)["zone"] == "Z2"
    assert not list(state.glob("*migration*"))


def test_issuance_repairs_missing_repository_generation(server):
    import shutil

    admin, _, _ = server
    assert admin.obtain(DOMAIN, "issue") == 1
    shutil.rmtree(admin.repo.files.directory(DOMAIN, 1))
    assert admin.obtain(DOMAIN, "issue") == 2
    assert admin.repo.files.current(DOMAIN) == 2


def test_listener_accepts_inherited_unix_socket(server):
    import socket
    import subprocess
    import sys

    admin, _, _ = server
    path = admin.root / "run/test.sock"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(5)
        args = [
            sys.executable,
            "-c",
            "from server.api import main; main()",
            "--root",
            str(admin.root),
            "--fd",
            str(listener.fileno()),
        ]
        with subprocess.Popen(
            args, pass_fds=(listener.fileno(),), stderr=subprocess.PIPE
        ) as service:
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(5)
                    client.connect(str(path))
                    client.sendall(
                        b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    )
                    with client.makefile("rb") as stream:
                        response = stream.read()
                assert b"HTTP/1.1 200 OK" in response
                assert b"cache-control: no-store" in response.lower()
            finally:
                service.terminate()
                service.wait(timeout=5)


def test_client_rejects_bundle_checksum_mismatch(server, installed):
    from client_linux.certificate import unpack_bundle
    from server.certificate import make_bundle

    admin, _, _ = server
    client, remote, state = installed
    admin.obtain(DOMAIN, "renew")

    def tamper(payload):
        files = unpack_bundle(payload)
        manifest = files.pop("manifest.json")
        files["privkey.pem"] += b"\n"
        return make_bundle(files, manifest)

    remote.modify = tamper
    with pytest.raises(ValueError, match="bundle does not match"):
        client.update(state)
    assert client.files.current(DOMAIN) == 1
    assert not client.files.directory(DOMAIN, 2).exists()


def test_server_cli_status_and_client_listing_keep_json_optional(server, caplog):
    import json
    import subprocess
    import sys

    admin, _, _ = server
    admin.user_change("git", "add")
    with caplog.at_level(logging.INFO, logger="clm"):
        admin.user_change("git", "grant", WILDCARD)
    assert "Looking up the public DNS challenge" in caplog.text
    assert "Saving access for user git" in caplog.text
    admin.repo.ensure(DOMAIN, "ec-256")
    admin.event("issue", identifier=DOMAIN, detail="Missing public CNAME")
    command = [
        sys.executable,
        "-c",
        "from server.cli import main; raise SystemExit(main())",
        "--root",
        str(admin.root),
    ]

    def run(*arguments):
        return subprocess.run([*command, *arguments], check=True, capture_output=True, text=True)

    text = run("status")
    assert not text.stderr
    assert WILDCARD in text.stdout
    assert "Not issued" in text.stdout
    assert "Missing public CNAME" in text.stdout
    assert " UTC" in text.stdout
    assert "certificates=[" not in text.stdout
    structured = run("status", "--json")
    assert not structured.stderr
    report = json.loads(structured.stdout)
    assert report["certificates"][0]["identifier"] == WILDCARD
    assert report["repository_inconsistencies"] == []
    client = run("user", "show", "git")
    assert "- *.example.com" in client.stdout
    assert "['" not in client.stdout
    records = (admin.root / "logs/clm.log").read_text().splitlines()
    assert all(json.loads(line).get("message") for line in records)


def test_client_cli_status_supports_readable_and_json_output(installed, capsys):
    import json

    from client_linux.cli import arguments, dispatch

    client, _, _ = installed
    parser = arguments()
    dispatch(parser.parse_args(["status"]), client)
    stdout, stderr = capsys.readouterr()
    assert DOMAIN in stdout
    assert "Generation" in stdout
    assert " UTC" in stdout
    assert "Certificate path" in stdout
    assert stdout.splitlines()[0].split() == ["User", "git"]
    assert "{" not in stdout
    assert not stderr
    dispatch(parser.parse_args(["status", "--json"]), client)
    stdout, stderr = capsys.readouterr()
    report = json.loads(stdout)
    assert report["user"] == "git"
    assert report["certificates"][0]["identifier"] == DOMAIN
    assert "token" not in report
    assert not stderr


def test_client_rejects_a_config_readable_by_other_users(installed):
    client, _, state = installed
    client.config_file.chmod(0o644)
    with pytest.raises(ValueError, match="readable only by their owner"):
        client.update(state)


def test_update_requires_the_configured_name_before_contacting_server(installed):
    client, remote, state = installed
    client.config_file.write_text(client.config_file.read_text().replace("user: git\n", ""))
    with pytest.raises(ValueError, match="Set a valid user name"):
        client.update(state)
    assert remote.downloads == 1


def test_renewal_not_due_finishes_without_exporting(server, monkeypatch, caplog):
    from server.cli import dispatch, parser

    admin, engine, _ = server
    admin.obtain(WILDCARD, "issue")

    def unexpected_export(*args):
        pytest.fail("Renewal is not due, so there is nothing to export")

    monkeypatch.setattr(engine, "export", unexpected_export)
    engine.skip = True
    cli = parser()
    with caplog.at_level(logging.INFO, logger="clm"):
        assert dispatch(admin, cli.parse_args(["cert", "renew", "--all"]), cli) == 0
    assert "Renewal is not due" in caplog.text
    assert "Exporting and validating" not in caplog.text
    assert admin.repo.files.current(WILDCARD) == 1
    assert admin.repo.certificate(WILDCARD)["last_error"] is None
    assert not admin._candidate("first", WILDCARD).exists()


def test_failed_export_retries_ready_certificate_without_another_acme_request(server, monkeypatch):
    admin, engine, _ = server
    admin.obtain(WILDCARD, "issue")

    def failed_export(*args):
        raise ValueError("ACME install-cert failed with exit status 1")

    with monkeypatch.context() as patches:
        patches.setattr(engine, "export", failed_export)
        with pytest.raises(ValueError, match="install-cert failed"):
            admin.obtain(WILDCARD, "renew")
    assert admin.repo.files.current(WILDCARD) == 1
    assert admin._candidate("first", WILDCARD).is_file()
    requested = len(engine.calls)
    assert admin.obtain(WILDCARD, "renew") == 2
    assert len(engine.calls) == requested
    assert admin.repo.certificate(WILDCARD)["last_error"] is None


def test_renewal_already_in_acme_is_recovered_after_interruption(server, monkeypatch):
    admin, engine, _ = server
    admin.obtain(WILDCARD, "issue")
    obtain = engine.obtain

    def interrupted(*args, **kwargs):
        obtain(*args, **kwargs)
        raise RuntimeError("Interrupted after ACME completed")

    with monkeypatch.context() as patches:
        patches.setattr(engine, "obtain", interrupted)
        with pytest.raises(RuntimeError, match="Interrupted"):
            admin.obtain(WILDCARD, "renew")
    assert admin.repo.files.current(WILDCARD) == 1
    engine.skip = True
    assert admin.obtain(WILDCARD, "renew") == 2
    assert not admin._candidate("first", WILDCARD).exists()


@pytest.fixture
def local_tls(server, monkeypatch):
    from server import tls

    admin, engine, _ = server
    config = admin.root / "config"
    config.mkdir()
    (config / "clm.yaml").write_text(f"account_email: ops@example.com\nserver_tls: {DOMAIN}\n")
    calls = []
    monkeypatch.setattr(tls, "systemctl", lambda *args: calls.append(args))
    monkeypatch.setattr(Remote, "get", lambda *a: pytest.fail("Unexpected distribution request"))
    return admin, engine, admin.root / "tls/current", calls


def test_server_tls_bootstrap_repair_and_automatic_renewal(local_tls):
    from server.cli import dispatch, parser

    admin, engine, live, calls = local_tls
    cli = parser()
    renew = cli.parse_args(["cert", "renew", "--all"])
    deploy = cli.parse_args(["tls"])
    assert dispatch(admin, renew, cli) == 0
    assert calls == [("start", "clm-nginx-check.service"), ("reload-or-restart", "nginx.service")]
    key = live / "privkey.pem"
    original = key.read_bytes()
    assert key.stat().st_mode & 0o777 == 0o600
    assert not admin.db.all("SELECT * FROM grants")
    assert dispatch(admin, deploy, cli) == 0
    assert len(calls) == 2 and len(engine.calls) == 1
    key.unlink()
    assert dispatch(admin, deploy, cli) == 0
    assert key.read_bytes() == original
    assert len(calls) == 4 and len(engine.calls) == 1
    live.unlink()
    assert dispatch(admin, deploy, cli) == 0
    assert key.read_bytes() == original
    assert dispatch(admin, renew, cli) == 0
    assert key.read_bytes() != original
    engine.skip = True
    assert dispatch(admin, renew, cli) == 0
    assert len(calls) == 8
    assert admin.repo.files.current(DOMAIN) == 2
    assert not (live.parent / "pending.json").exists()


@pytest.mark.parametrize("failure", ["start", "reload-or-restart"])
def test_local_tls_failure_restores_previous_and_retries_without_reissue(
    local_tls, monkeypatch, failure
):
    from server import tls

    admin, engine, live, calls = local_tls
    admin.obtain(DOMAIN, "issue")
    old = (live / "privkey.pem").read_bytes()

    def fail_once(*args):
        if args[0] == failure and (live / "privkey.pem").read_bytes() != old:
            monkeypatch.setattr(tls, "systemctl", lambda *args: calls.append(args))
            raise ValueError("Nginx mock failed")
        calls.append(args)

    monkeypatch.setattr(tls, "systemctl", fail_once)
    with pytest.raises(ValueError, match="Nginx mock failed"):
        admin.obtain(DOMAIN, "renew")
    assert (live / "privkey.pem").read_bytes() == old
    assert admin.repo.files.current(DOMAIN) == 2
    assert admin.obtain(DOMAIN, "issue") == 2
    assert (live / "privkey.pem").read_bytes() != old
    assert len(engine.calls) == 2


def test_local_tls_recovers_expired_or_missing_source(local_tls, pki):
    admin, engine, live, _ = local_tls
    admin.obtain(DOMAIN, "issue")
    expired = pki[1](DOMAIN, expired=True)
    for name, data in expired.items():
        (live / name).write_bytes(data)
    assert admin.obtain(DOMAIN, "issue") == 1
    assert len(engine.calls) == 1
    assert (live / "fullchain.pem").read_bytes() != expired["fullchain.pem"]
    (admin.repo.files.directory(DOMAIN, 1) / "cert.pem").unlink()
    assert admin.obtain(DOMAIN, "issue") == 2
    assert engine.calls[-1][-1] is True


@pytest.mark.parametrize(
    "damage",
    [
        "privkey.pem",
        "cert.pem",
        "fullchain.pem",
        "chain.pem",
        "manifest.json",
        "current",
        "directory",
    ],
)
def test_client_same_generation_recovery(server, installed, damage):
    import shutil

    _, engine, _ = server
    client, remote, state = installed
    directory = client.files.directory(DOMAIN, 1)
    original = {path.name: path.read_bytes() for path in directory.iterdir()}
    calls = len(engine.calls)
    if damage == "current":
        (client.files.base(DOMAIN) / "current").unlink()
    elif damage == "directory":
        shutil.rmtree(directory)
    elif damage in ("privkey.pem", "manifest.json"):
        (directory / damage).write_bytes(b"damaged")
    else:
        (directory / damage).unlink()
    hook = client.hooks / "reload"
    hook.write_text('#!/bin/sh\ntouch "$CLM_CLIENT_ROOT/reloaded"\n')
    hook.chmod(0o700)
    assert client.update(state) == (1, 1)
    assert remote.downloads == (1 if damage in ("manifest.json", "current") else 2)
    assert (client.root / "reloaded").exists() == (damage != "manifest.json")
    assert len(engine.calls) == calls
    assert client.files.current(DOMAIN) == 1
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == original
    assert client.update(state) == (1, 0)
    assert not (directory.parent / ".repair").exists()


def test_validation_blocks_reload_and_rolls_back_whole_batch(server, installed):
    admin, _, _ = server
    client, _, state = installed
    admin.obtain(DOMAIN, "renew")
    admin.user_change("git", "grant", WILDCARD)
    validators = client.root / "config/validate.d"
    validators.mkdir(mode=0o700)
    validate = validators / "check"
    reload = client.hooks / "reload"
    for hook in (validate, reload):
        hook.write_text('#!/bin/sh\necho "$CLM_HOOK_EVENT" >> "$CLM_CLIENT_ROOT/events"\n')
        hook.chmod(0o700)
    validate.write_text(validate.read_text() + "exit 1\n")
    with pytest.raises(ValueError, match="check failed during validate"):
        client.update(state)
    assert client.files.current(DOMAIN) == 1 and client.files.current(WILDCARD) is None
    assert (client.root / "events").read_text() == "validate\n"
    validate.write_text(reload.read_text())
    assert client.update(state) == (2, 2)
    assert (client.root / "events").read_text() == "validate\nvalidate\nupdated\n"


def test_interrupted_same_generation_repair_rolls_back_then_retries(installed, monkeypatch):
    client, remote, state = installed
    key = client.files.directory(DOMAIN, 1) / "privkey.pem"
    original = key.read_bytes()
    key.unlink()
    exchange = client.files.exchange

    def interrupt(*args, **kwargs):
        exchange(*args, **kwargs)
        raise RuntimeError("killed")

    with monkeypatch.context() as patches:
        patches.setattr(client.files, "exchange", interrupt)
        with pytest.raises(RuntimeError):
            client.update(state)
    assert key.read_bytes() == original
    state = client.state()
    client.recover(state)
    assert not key.exists()
    assert client.update(state) == (1, 1)
    assert key.read_bytes() == original
    assert not (key.parent.parent / ".repair").exists()


def test_reject_replacement_for_immutable_generation(installed, monkeypatch):
    client, remote, state = installed
    manifest = remote.manifest(DOMAIN)
    monkeypatch.setattr(remote, "manifest", lambda name: {**manifest, "serial": "123"})
    with pytest.raises(ValueError, match="immutable"):
        client.update(state)
    assert remote.downloads == 1


def test_repair_rejects_mismatched_key_and_untrusted_hook(server, installed, pki):
    from client_linux.certificate import unpack_bundle
    from server.certificate import make_bundle

    admin, _, _ = server
    client, remote, state = installed
    admin.obtain(DOMAIN, "renew")

    def mismatch(data):
        files = unpack_bundle(data)
        files["privkey.pem"] = pki[1](DOMAIN)["privkey.pem"]
        return make_bundle(files, files.pop("manifest.json"))

    remote.modify = mismatch
    with pytest.raises(ValueError, match="Private key does not match"):
        client.update(state)
    assert client.files.current(DOMAIN) == 1
    remote.modify = lambda data: data
    validator = client.root / "config/validate.d/bad"
    validator.parent.mkdir(mode=0o700)
    validator.write_text("#!/bin/sh\nexit 0\n")
    validator.chmod(0o777)
    with pytest.raises(ValueError, match="Unsafe ownership"):
        client.update(state)
    assert client.files.current(DOMAIN) == 1


def test_failed_repair_retains_working_previous_and_rejects_downgrade(server, installed):
    admin, _, _ = server
    client, _, state = installed
    admin.obtain(DOMAIN, "renew")
    client.update(state)
    (client.files.directory(DOMAIN, 2) / "privkey.pem").unlink()
    hook = client.hooks / "reload"
    hook.write_text('#!/bin/sh\n[ "$CLM_HOOK_EVENT" = rollback ]\n')
    hook.chmod(0o700)
    with pytest.raises(ValueError, match="reload failed"):
        client.update(state)
    assert client.files.current(DOMAIN) == 1
    assert state["certificates"][DOMAIN]["version"] == 2
    hook.unlink()
    assert client.update(state) == (1, 1)
    assert client.files.current(DOMAIN) == 2


def test_local_tls_recovers_interrupted_reload(local_tls, monkeypatch):
    from server import tls

    admin, engine, live, _ = local_tls
    admin.obtain(DOMAIN, "issue")

    def interrupted(*args):
        if args[0] == "reload-or-restart":
            raise RuntimeError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(tls, "systemctl", interrupted)
        with pytest.raises(RuntimeError):
            admin.obtain(DOMAIN, "renew")
    assert (live.parent / "pending.json").is_file()
    assert admin.obtain(DOMAIN, "issue") == 2
    assert len(engine.calls) == 2
    assert not (live.parent / "pending.json").exists()
    assert (live / "privkey.pem").read_bytes() == engine.exports["first", DOMAIN]["privkey.pem"]


def test_lost_client_state_never_prunes_live_certificate(server, installed):
    admin, _, _ = server
    client, remote, _ = installed
    client.state_file.unlink()
    key = client.files.directory(DOMAIN, 1) / "privkey.pem"
    original = key.read_bytes()
    assert client.update(client.state()) == (1, 0)
    assert remote.downloads == 1
    assert client.state()["certificates"][DOMAIN]["version"] == 1
    admin.obtain(DOMAIN, "renew")
    client.state_file.unlink()
    with pytest.raises(ValueError, match="missing client state"):
        client.update(client.state())
    assert client.files.current(DOMAIN) == 1
    assert key.read_bytes() == original


def test_repair_does_not_follow_private_key_symlink(installed):
    client, _, state = installed
    key = client.files.directory(DOMAIN, 1) / "privkey.pem"
    original = key.read_bytes()
    other = client.root / "other"
    other.write_bytes(b"untouched")
    key.unlink()
    key.symlink_to(other)
    assert client.update(state) == (1, 1)
    assert not key.is_symlink() and key.read_bytes() == original
    assert other.read_bytes() == b"untouched"
