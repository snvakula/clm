import json
import subprocess
from pathlib import Path

import pytest

from server import cloudflare, dns_records
from server.acme import Acme
from server.dns import DNS

ZONE = "1" * 32
RECORD = "_acme-challenge.git.example.com"
VALUE = "X" * 43


@pytest.fixture
def dns(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "route53.yaml").write_text(
        "accounts: {legacy: {credentials_profile: primary}}\n"
        "challenge_aliases: {old.example.com: {account: legacy, hosted_zone_id: Z1}}\n"
    )
    examples = Path(__file__).resolve().parents[2] / "examples/server"
    (config / "dns.yaml").write_bytes((examples / "dns.yaml").read_bytes())
    for directory, content in (
        ("cloudflare", "[primary]\napi_token = token-one\n[secondary]\napi_token = token-two\n"),
        ("aws", "[primary]\naws_access_key_id = MOCK\naws_secret_access_key = SECRET\n"),
    ):
        path = config / directory / "credentials"
        path.parent.mkdir(mode=0o700)
        path.write_text(content)
        path.chmod(0o600)
    (tmp_path / "acme/instances").mkdir(parents=True)
    return DNS(config)


def test_most_specific_zone_and_delegation(dns):
    def lookup(name):
        return {
            "_acme-challenge.delegate.example.net": [RECORD],
            "_acme-challenge.legacy.example.net": ["_acme-challenge.old.example.com"],
        }.get(name, [])

    assert dns.discover("*.sub.example.com", lookup).account == "cloudflare.secondary_cf"
    assert dns.discover("www.Sub.Example.com", lookup).zone_name == "sub.example.com"
    assert dns.discover("notsub.example.com", lookup).zone == ZONE
    assert dns.discover("example.net", lookup).provider == "route53"
    assert dns.discover("delegate.example.net", lookup).record == RECORD
    assert dns.discover("legacy.example.net", lookup).account == "legacy"
    for name in ("notexample.com", "old.example.com"):
        with pytest.raises(ValueError, match="known challenge alias"):
            dns.discover(name, lookup)


@pytest.mark.parametrize(
    "replace",
    [
        ("sub.example.com:", "EXAMPLE.com.:"),
        ("secondary_cf:", "legacy:"),
        ("credentials_profile: secondary", "credentials_profile: primary"),
        ("provider: cloudflare", "provider: unknown"),
        ("account: primary_cf", "account: absent"),
        (ZONE, "../invalid"),
    ],
)
def test_ambiguous_or_invalid_config_fails_closed(dns, tmp_path, replace):
    path = tmp_path / "config/dns.yaml"
    path.write_text(path.read_text().replace(*replace))
    with pytest.raises(ValueError):
        DNS(path.parent)


def test_account_isolation_and_engine_arguments(dns, tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_SESSION_TOKEN", "unrelated")
    monkeypatch.setenv("CF_Key", "unrelated")
    engine = Acme(tmp_path, dns, "ops@example.com")
    calls = []

    def run(args, env, operation):
        calls.append((args, env))
        return 0

    monkeypatch.setattr(engine, "_run", run)
    for identifier in ("git.example.com", "sub.example.com", "delegated.example.org"):
        target = dns.target("old.example.com" if identifier.endswith(".org") else identifier)
        engine.obtain(target, identifier, "ec-256", issue=True, force=True)
    (args, first), (_, second), (aws_args, aws) = calls
    assert "dns_cf" in args and "--challenge-alias" not in args
    assert "dns_aws" in aws_args and "--challenge-alias" in aws_args
    assert first["CF_Token"] == "token-one" and second["CF_Token"] == "token-two"
    assert len({first["HOME"], second["HOME"], aws["HOME"]}) == 3
    assert not any(key.startswith("AWS_") for key in first)
    assert not any(key.startswith("CF_") for key in aws)
    assert "unrelated" not in repr(calls) and "token-one" not in repr(args)
    assert aws["AWS_SECRET_ACCESS_KEY"] == "SECRET"
    path = tmp_path / "config/cloudflare/credentials"
    path.chmod(0o644)
    with pytest.raises(ValueError, match="Invalid or missing") as error:
        engine._environment(dns.target("git.example.com"))
    assert "token-one" not in str(error.value)
    path.chmod(0o600)
    path.write_text("[DEFAULT]\napi_token = inherited\n[primary]\n")
    with pytest.raises(ValueError):
        dns.credentials("cloudflare.primary_cf")


def test_cf_journal_is_bound_to_account_and_zone(dns, tmp_path, monkeypatch):
    engine = Acme(tmp_path, dns, "ops@example.com")
    journal = engine.instance("cloudflare.primary_cf") / "dns-operation.json"
    journal.write_text(
        json.dumps(dict(record=RECORD, zone=ZONE, value=VALUE, comment="clm-" + ZONE))
    )
    journal.chmod(0o600)
    calls = []
    monkeypatch.setattr(engine, "_run", lambda *args: calls.append(args))
    engine.recover_dns()
    assert calls[0][0][-2:] == ["server.cloudflare", "recover"]
    assert calls[0][1]["CF_Token"] == "token-one" and VALUE not in repr(calls)
    journal.rename(engine.instance("cloudflare.secondary_cf") / journal.name)
    with pytest.raises(ValueError, match="original Cloudflare"):
        engine.recover_dns()
    assert len(calls) == 1


@pytest.mark.parametrize("lost_response", [True, False])
def test_cf_preserves_other_txt_and_recovers_uncertain_write(tmp_path, monkeypatch, lost_response):
    original = dict(type="TXT", name=RECORD, id="a" * 32, content='"keep"')
    records = [original]
    journal = tmp_path / "dns-operation.json"
    monkeypatch.setattr(
        dns_records,
        "public_nameservers",
        lambda name: ["ns.example.org"] if name == "example.com" else [],
    )

    def request(method, path, data=None):
        assert path.startswith(ZONE)
        if path == ZONE:
            return {
                "result": dict(
                    id=ZONE, name="example.com", status="active", name_servers=["ns.example.org"]
                )
            }
        if method == "GET":
            return dict(result=records, result_info=dict(count=len(records), page=1, total_pages=1))
        assert journal.stat().st_mode & 0o777 == 0o600
        if method == "POST":
            records.append({**data, "id": "b" * 32})
            if lost_response:
                raise OSError
            return {"result": records[-1]}
        assert method == "DELETE" and path.endswith("/" + "b" * 32)
        return {"result": records.pop(1)}

    monkeypatch.setattr(cloudflare, "request", request)
    params = journal, ZONE, "example.com", RECORD, VALUE
    if lost_response:
        with pytest.raises(OSError):
            cloudflare.change("add", *params)
    else:
        cloudflare.change("add", *params)
    assert journal.exists()
    other = {**original, "content": VALUE, "id": "c" * 32}
    records.append(other)
    cloudflare.change("remove", *params)
    assert records == [original, other] and not journal.exists()
    with pytest.raises(ValueError, match="already exists"):
        cloudflare.change("add", *params)
    assert not journal.exists()


def test_cloudflare_shell_hook_constrains_record_and_argv(tmp_path):
    hook = Path(__file__).resolve().parents[2] / "packaging/acme/dns_cf.sh"
    shim = tmp_path / "python"
    shim.write_text(
        '#!/bin/sh\n[ "$*" = "-m app.cloudflare $3" ] && [ "$CLM_TXT_VALUE" = "$EXPECTED" ]\n'
    )
    shim.chmod(0o700)
    env = dict(
        CLM_PYTHON=str(shim),
        CLM_DNS_MODULE="app.cloudflare",
        CLM_CHALLENGE_RECORD=RECORD,
        EXPECTED=VALUE,
    )
    for name in ("add", "rm"):
        for record in (RECORD, "other.example.com"):
            result = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    f'. "$1"; dns_cf_{name} "$2" "$EXPECTED"',
                    "test",
                    str(hook),
                    record,
                ],
                env=env,
            )
            assert (result.returncode == 0) == (record == RECORD)


def test_only_clm_hooks_are_accepted(tmp_path, dns):
    engine = Acme(tmp_path, dns, "ops@example.com")
    folder = engine.engine / "dnsapi"
    folder.mkdir()
    (engine.engine / "acme.sh").touch(mode=0o700)
    (engine.engine / "recover-dns.sh").touch()
    (folder / "dns_aws.sh").write_text("CLM_DNS_MODULE dns_aws_rm() dns_aws_clm_recover()")
    cf = folder / "dns_cf.sh"
    cf.write_text("dns_cf_rm() { _saveaccountconf_mutable CF_Token; }")
    assert not engine.ready()
    cf.write_bytes((Path(__file__).resolve().parents[2] / "packaging/acme/dns_cf.sh").read_bytes())
    assert engine.ready()


def test_cf_request_uses_verified_https_and_no_redirect(monkeypatch):
    import io
    import urllib.request

    from server.route53 import NoRedirect

    class MockOpener:
        def open(self, req, *, timeout):
            assert req.full_url == "https://api.cloudflare.com/client/v4/zones/" + ZONE
            assert req.get_header("Authorization") == "Bearer token-one"
            assert req.data is None
            return io.BytesIO(b'{"success": true, "result": {}}')

    def build(*handlers):
        assert any(isinstance(handler, NoRedirect) for handler in handlers)
        return MockOpener()

    monkeypatch.setenv("CF_Token", "token-one")
    monkeypatch.setattr(urllib.request, "build_opener", build)
    assert cloudflare.request("GET", ZONE)["success"]
