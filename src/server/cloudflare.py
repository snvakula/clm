"""Zone-scoped Cloudflare DNS-01 operations for the acme.sh hook."""

import json
import os
import re
import secrets
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .certificate import json_bytes
from .dns_records import verify_delegation
from .filesystem import read_regular, sync_directory, write_atomic
from .route53 import PREFIX, NoRedirect, dns_name, profile

CLOUDFLARE_ID = re.compile("[a-f0-9]{32}")
LIMIT = 512 * 1024
VALUE = re.compile(r"[A-Za-z0-9_-]{43}")


def credentials(path: Path, section: str) -> dict[str, str]:
    entry = profile(path, section)
    if set(entry) != {"api_token"} or not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,512}", entry["api_token"]
    ):
        raise ValueError("Invalid Cloudflare profile")
    return {"CF_Token": entry["api_token"]}


def request(method: str, path: str, data: dict | None = None) -> dict[str, Any]:
    req = urllib.request.Request(
        "https://api.cloudflare.com/client/v4/zones/" + path,
        data=json_bytes(data) if data else None,
        headers={
            "Authorization": "Bearer " + os.environ["CF_Token"],
            "Content-Type": "application/json",
        },
        method=method,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=30) as response:
        body = response.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise ValueError("Cloudflare response too large")
    payload = json.loads(body)
    if not isinstance(payload, dict) or payload.get("success") is not True:
        raise ValueError("Cloudflare request failed")
    return payload


def entry(path: Path) -> dict[str, str]:
    saved = json.loads(read_regular(path, 4096, private=True))
    if (
        not isinstance(saved, dict)
        or set(saved) != {"record", "zone", "value", "comment"}
        or not all(isinstance(item, str) for item in saved.values())
        or not saved["record"].startswith(PREFIX)
        or dns_name(saved["record"]) != saved["record"]
        or not CLOUDFLARE_ID.fullmatch(saved["zone"])
        or not VALUE.fullmatch(saved["value"])
        or not re.fullmatch("clm-[a-f0-9]{32}", saved["comment"])
    ):
        raise ValueError("Invalid Cloudflare recovery journal")
    return saved


def records(zone: str, record: str) -> list[dict]:
    result = []
    for page in range(1, 101):
        query = urllib.parse.urlencode(
            {"type": "TXT", "name": record, "page": page, "per_page": 100}
        )
        payload = request("GET", f"{zone}/dns_records?{query}")
        items = payload["result"]
        info = payload["result_info"]
        if not isinstance(items, list) or info["page"] != page or info["count"] != len(items):
            raise ValueError("Unexpected Cloudflare page")
        for item in items:
            if (
                item["type"] != "TXT"
                or item["name"] != record
                or not CLOUDFLARE_ID.fullmatch(item["id"])
                or not isinstance(item["content"], str)
            ):
                raise ValueError("Unexpected Cloudflare record")
            result.append(item)
        if page >= info["total_pages"]:
            return result
    raise ValueError("Too many Cloudflare records")


def change(action: str, journal: Path, zone: str, name: str, record: str, value: str) -> None:
    if (
        not CLOUDFLARE_ID.fullmatch(zone)
        or dns_name(name) != name
        or dns_name(record) != record
        or not record.startswith(PREFIX)
        or not record.endswith("." + name)
        or not VALUE.fullmatch(value)
    ):
        raise ValueError("Invalid Cloudflare challenge")
    endpoint = f"{zone}/dns_records"
    if action == "add":
        if journal.exists():
            raise ValueError("Cloudflare cleanup required")
        hosted = request("GET", zone)["result"]
        if hosted["id"] != zone or hosted["name"] != name or hosted["status"] != "active":
            raise ValueError("Unexpected Cloudflare zone")
        verify_delegation(name, record, {dns_name(ns) for ns in hosted["name_servers"]})
        if any(item["content"].strip('"') == value for item in records(zone, record)):
            raise ValueError("Challenge TXT value already exists")
        # The comment identifies our write even if the POST response is lost.
        comment = "clm-" + secrets.token_hex(16)
        write_atomic(
            journal, json_bytes(dict(record=record, zone=zone, value=value, comment=comment))
        )
        data = dict(type="TXT", name=record, content=f'"{value}"', ttl=120, comment=comment)
        created = request("POST", endpoint, data)["result"]
        if (
            not CLOUDFLARE_ID.fullmatch(created["id"])
            or created["name"] != record
            or created["type"] != "TXT"
            or created["content"].strip('"') != value
            or created["comment"] != comment
        ):
            raise ValueError("Unexpected Cloudflare creation result")
        return
    if action != "remove":
        raise ValueError("Invalid Cloudflare operation")
    if not journal.exists():
        return
    saved = entry(journal)
    if (saved["zone"], saved["record"], saved["value"]) != (zone, record, value):
        raise ValueError("Cloudflare journal mismatch")
    owned = [item for item in records(zone, record) if item.get("comment") == saved["comment"]]
    if owned:
        if len(owned) != 1 or owned[0]["content"].strip('"') != value:
            raise ValueError("Cloudflare challenge modified during validation")
        record_id = owned[0]["id"]
        if request("DELETE", f"{endpoint}/{record_id}")["result"]["id"] != record_id:
            raise ValueError("Unexpected Cloudflare deletion result")
    journal.unlink()
    sync_directory(journal.parent)


def main() -> int:
    try:
        path = Path(os.environ["CLM_DNS_JOURNAL"])
        action = sys.argv[1]
        value = entry(path)["value"] if action == "recover" else os.environ["CLM_TXT_VALUE"]
        change(
            "remove" if action == "recover" else action,
            path,
            os.environ["CLM_HOSTED_ZONE"],
            os.environ["CLM_ZONE_NAME"],
            os.environ["CLM_CHALLENGE_RECORD"],
            value,
        )
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        print("CLM Cloudflare validation or recovery failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
