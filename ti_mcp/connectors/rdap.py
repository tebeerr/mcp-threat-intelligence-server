"""Registration data over RDAP: domain age, and the owner and country of a network.

IANA publishes which registry is responsible for each TLD and address block.
Only those registries are queried, never the indicator and never a third party.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from publicsuffixlist import PublicSuffixList

from ti_mcp.config import RDAPSettings
from ti_mcp.connectors.base import error_result
from ti_mcp.connectors.http import SourceError, request_json
from ti_mcp.domain.models import (
    ErrorCode,
    HostFacts,
    Indicator,
    IndicatorType,
    SourceResult,
    SourceStatus,
)
from ti_mcp.domain.timestamps import parse_timestamp

_REGISTRY_LISTS = ("dns", "ipv4", "ipv6")
_REGISTRY_LIST_TTL_SECONDS = 24 * 3600.0
_FAILURE_PAUSE_SECONDS = 60.0
_NEW_DOMAIN_DAYS = 30
_MAX_TEXT = 100

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class _Registries:
    """Where IANA says to ask, by TLD and by address block."""

    tlds: dict[str, str]
    networks: list[tuple[_Network, str]]
    hosts: frozenset[str]

    def for_address(self, address: _Address) -> str | None:
        matches = [
            (network.prefixlen, url)
            for network, url in self.networks
            if network.version == address.version and address in network
        ]
        return max(matches)[1] if matches else None


class RDAPConnector:
    name = "rdap"

    def __init__(
        self,
        settings: RDAPSettings,
        client: httpx.AsyncClient,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._client = client
        self._clock = clock
        self._registries: _Registries | None = None
        self._failure: ErrorCode | None = None
        self._refresh_at = 0.0
        self._lock = asyncio.Lock()
        self._registrable = PublicSuffixList(only_icann=True)
        self._with_shared_services = PublicSuffixList()

    async def lookup(self, indicator: Indicator) -> SourceResult:
        retrieved_at = datetime.now(timezone.utc)
        host = indicator.value
        if indicator.type == IndicatorType.URL:
            host = urlsplit(host).hostname or ""
        try:
            address = _address(host)
            if address is not None:
                return await self._lookup_address(address, retrieved_at)
            return await self._lookup_domain(host.rstrip("."), retrieved_at)
        except SourceError as exc:
            return error_result(self.name, retrieved_at, exc.code, exc.retry_after_seconds)

    async def _lookup_domain(self, host: str, retrieved_at: datetime) -> SourceResult:
        domain = self._registrable.privatesuffix(host)
        if domain is None:
            return self._no_answer(retrieved_at, "This name is not a registrable domain")
        if self._with_shared_services.privatesuffix(host) != domain:
            # user.github.io: the age of github.io would make a new site look old.
            return self._no_answer(
                retrieved_at, f"Hosted under the shared service {domain}: its age says nothing"
            )
        registries = await self._load_registries()
        base = registries.tlds.get(domain.rsplit(".", 1)[-1])
        if base is None:
            return self._no_answer(retrieved_at, "The registry of this TLD has no RDAP service")
        payload = await self._query(f"{base}domain/{quote(domain, safe='')}", registries)
        if payload is None:
            return self._no_answer(retrieved_at, f"{domain} is not in its registry")

        registered_at = _event_date(payload, "registration")
        if registered_at is None:
            return self._no_answer(
                retrieved_at, f"The registry gives no registration date for {domain}"
            )
        age = max(0, (retrieved_at - registered_at).days)
        is_new = age < _NEW_DOMAIN_DAYS
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            retrieved_at=retrieved_at,
            facts=HostFacts(
                registered_domain=domain,
                registered_at=registered_at,
                domain_age_days=age,
                recently_registered=is_new,
            ),
            note=f"{domain} was registered {age} day(s) ago"
            + (f": under {_NEW_DOMAIN_DAYS} days is suspicious, not proof" if is_new else ""),
        )

    async def _lookup_address(self, address: _Address, retrieved_at: datetime) -> SourceResult:
        registries = await self._load_registries()
        base = registries.for_address(address)
        if base is None:
            return self._no_answer(retrieved_at, "No registry covers this address")
        payload = await self._query(f"{base}ip/{quote(str(address), safe=':')}", registries)
        if payload is None:
            return self._no_answer(retrieved_at, "The registry has no record for this address")
        owner, owner_country = _registrant(payload)
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            retrieved_at=retrieved_at,
            facts=HostFacts(
                network_name=_text(payload.get("name")),
                network_owner=owner,
                country=_text(payload.get("country")) or owner_country,
            ),
            note="Country where the network is registered, not where the machine is",
        )

    async def _query(self, url: str, registries: _Registries) -> dict[str, Any] | None:
        return await request_json(
            self._client,
            "GET",
            url,
            # Registries hand over transferred blocks by redirect: only to each other.
            redirect_hosts=registries.hosts,
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=self._settings.timeout_seconds,
        )

    async def _load_registries(self) -> _Registries:
        async with self._lock:
            if self._clock() >= self._refresh_at:
                try:
                    lists = await asyncio.gather(*(
                        request_json(
                            self._client,
                            "GET",
                            f"{self._settings.bootstrap_url}/{name}.json",
                            timeout=self._settings.timeout_seconds,
                        )
                        for name in _REGISTRY_LISTS
                    ))
                    self._registries = _parse_registries(lists)
                    self._failure = None
                    self._refresh_at = self._clock() + _REGISTRY_LIST_TTL_SECONDS
                except SourceError as exc:
                    # Registries rarely change: an earlier list stays in use.
                    self._failure = exc.code
                    self._refresh_at = self._clock() + _FAILURE_PAUSE_SECONDS
            if self._registries is None:
                raise SourceError(self._failure or ErrorCode.SOURCE_UNAVAILABLE)
            return self._registries

    def _no_answer(self, retrieved_at: datetime, note: str) -> SourceResult:
        return SourceResult(
            name=self.name, status=SourceStatus.OK, retrieved_at=retrieved_at, note=note
        )


def _parse_registries(lists: list[dict[str, Any] | None]) -> _Registries:
    tlds: dict[str, str] = {}
    networks: list[tuple[_Network, str]] = []
    for index, payload in enumerate(lists):
        services = payload.get("services") if payload else None
        for service in services if isinstance(services, list) else []:
            if not isinstance(service, list) or len(service) != 2:
                continue
            url = next(
                (u for u in service[1] if isinstance(u, str) and u.startswith("https://")), None
            )
            if url is None:
                continue
            url = url.rstrip("/") + "/"
            for entry in service[0]:
                if not isinstance(entry, str):
                    continue
                if index == 0:
                    tlds[entry.lower()] = url
                    continue
                try:
                    networks.append((ipaddress.ip_network(entry), url))
                except ValueError:
                    continue
    if not tlds or not networks:
        raise SourceError(ErrorCode.SOURCE_UNAVAILABLE)
    urls = {*tlds.values(), *(url for _, url in networks)}
    return _Registries(tlds, networks, frozenset(urlsplit(url).hostname or "" for url in urls))


def _address(host: str) -> _Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _event_date(payload: dict[str, Any], action: str) -> datetime | None:
    for event in _dicts(payload.get("events")):
        if event.get("eventAction") == action:
            return parse_timestamp(event.get("eventDate"))
    return None


def _registrant(payload: dict[str, Any]) -> tuple[str | None, str | None]:
    """Name and country of the network's holder, from its jCard (RFC 7095).

    RIPE also lists the accounts that may edit the record as registrants, named by
    their own handle: an organization wins, and a bare handle is never an owner.
    """
    fallback: tuple[str | None, str | None] = (None, None)
    for entity in _dicts(payload.get("entities")):
        roles = entity.get("roles")
        card = entity.get("vcardArray")
        if not isinstance(roles, list) or "registrant" not in roles:
            continue
        if not isinstance(card, list) or len(card) != 2 or not isinstance(card[1], list):
            continue
        name = country = kind = None
        for field in card[1]:
            if not isinstance(field, list) or len(field) < 4:
                continue
            if field[0] == "fn":
                name = _text(field[3])
            elif field[0] == "kind":
                kind = field[3]
            elif field[0] == "adr":
                country = _address_country(field)
        if name is None or name == entity.get("handle"):
            continue
        if kind == "org":
            return name, country
        if fallback[0] is None:
            fallback = name, country
    return fallback


def _address_country(field: list[Any]) -> str | None:
    """The last part of a structured address, or the last line of its label."""
    if isinstance(field[3], list) and field[3] and _text(field[3][-1]):
        return _text(field[3][-1])
    label = field[1].get("label") if isinstance(field[1], dict) else None
    lines = label.strip().splitlines() if isinstance(label, str) else []
    return _text(lines[-1]) if lines else None


def _dicts(value: object) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _text(value: object) -> str | None:
    """Registration data is written by the holder: bounded and printable only."""
    if not isinstance(value, str):
        return None
    return "".join(c for c in value if c.isprintable()).strip()[:_MAX_TEXT] or None
