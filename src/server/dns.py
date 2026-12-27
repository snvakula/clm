"""Explicit public DNS zones alongside the original Route 53 aliases."""

import re
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

from . import cloudflare, dns_records
from .config import load_config
from .identity import normalise_identifier
from .route53 import LABEL, ZONE, Route53, Target


class Provider(NamedTuple):
    title: str
    plugin: str
    zone_id: re.Pattern[str]
    helper: ModuleType


PROVIDERS = {
    "route53": Provider("Route 53", "dns_aws", ZONE, dns_records),
    "cloudflare": Provider("Cloudflare", "dns_cf", cloudflare.CLOUDFLARE_ID, cloudflare),
}


def provider_for(account: str) -> str:
    provider = account.split(".", 1)[0] if "." in account else "route53"
    if provider not in PROVIDERS:
        raise ValueError("Unknown DNS provider")
    return provider


class DNS(Route53):
    def __init__(self, config: Path) -> None:
        super().__init__(config)
        self.config = config
        self.zones: dict[str, Target] = {}
        path = config / "dns.yaml"
        if not path.exists() and not path.is_symlink():
            return
        settings = load_config(path)
        if set(settings) != {"accounts", "zones"} or not all(
            isinstance(value, dict) for value in settings.values()
        ):
            raise ValueError("Expected DNS accounts and zones")
        names = {name: name for name in self.accounts}
        profiles = {("route53", name) for name in self.accounts.values()}
        for name, entry in settings["accounts"].items():
            if (
                not LABEL.fullmatch(name)
                or name in names
                or not isinstance(entry, dict)
                or set(entry) != {"provider", "credentials_profile"}
                or not isinstance(entry["provider"], str)
                or entry["provider"] not in PROVIDERS
                or not isinstance(entry["credentials_profile"], str)
                or not LABEL.fullmatch(entry["credentials_profile"])
            ):
                raise ValueError("Invalid or duplicate DNS account")
            provider, section = entry["provider"], entry["credentials_profile"]
            if (provider, section) in profiles:
                raise ValueError("Each DNS account requires a distinct credentials profile")
            profiles.add((provider, section))
            # A dot is forbidden in legacy labels. Keep existing AWS instance paths intact.
            account = name if provider == "route53" else f"{provider}.{name}"
            names[name] = account
            self.accounts[account] = section
        for name, entry in settings["zones"].items():
            zone = normalise_identifier(name)
            if (
                zone.startswith("*.")
                or zone in self.zones
                or zone in self.aliases
                or not isinstance(entry, dict)
                or set(entry) != {"account", "hosted_zone_id"}
                or not isinstance(entry["account"], str)
                or entry["account"] not in names
            ):
                raise ValueError("Invalid or ambiguous DNS zone")
            account = names[entry["account"]]
            provider = provider_for(account)
            zone_id = entry["hosted_zone_id"]
            if not isinstance(zone_id, str) or not PROVIDERS[provider].zone_id.fullmatch(zone_id):
                raise ValueError("Invalid hosted zone ID")
            self.zones[zone] = Target(account, zone, zone_id, provider, zone)

    def target(self, alias: str) -> Target | None:
        if alias in self.aliases:
            return self.aliases[alias]
        if not self.zones:
            return None
        name = normalise_identifier(alias)
        while "." in name:
            if zone := self.zones.get(name):
                return Target(zone.account, alias, zone.zone, zone.provider, name)
            name = name.split(".", 1)[1]
        return None

    def credentials(self, account: str) -> dict[str, str]:
        name = provider_for(account)
        if name == "route53":
            return super().credentials(account)
        provider = PROVIDERS[name]
        try:
            return provider.helper.credentials(
                self.config / name / "credentials", self.accounts[account]
            )
        except (KeyError, OSError, ValueError):
            raise ValueError(
                f"Invalid or missing {provider.title} credentials for {account}"
            ) from None
