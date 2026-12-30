"""Domain age, network owner and country from RDAP."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from tests.integration.test_mcp_server import StubConnector
from ti_mcp.config import RDAPSettings
from ti_mcp.connectors.rdap import RDAPConnector
from ti_mcp.domain.analysis import AnalysisService, ContextSource
from ti_mcp.domain.models import ErrorCode, IndicatorType, SourceStatus
from ti_mcp.domain.validation import validate_indicator

BOOTSTRAP = {
    "/rdap/dns.json": [[["example", "uk"], ["http://old.test/", "https://registry.test/v1/"]],
                       [["insecure"], ["http://plain.test/"]]],
    "/rdap/ipv4.json": [[["198.0.0.0/8"], ["https://arin.test/"]],
                        [["198.51.100.0/24"], ["https://ripe.test"]]],
    "/rdap/ipv6.json": [[["2001:db8::/32"], ["https://ripe.test/"]]],
}


class Registry:
    def __init__(self, *responses, bootstrap_status=200):
        self.responses = list(responses)
        self.bootstrap_status = bootstrap_status
        self.queries, self.bootstraps = [], 0
        self.now = 0.0
        self.connector = RDAPConnector(
            RDAPSettings(),
            httpx.AsyncClient(transport=httpx.MockTransport(self.handle)),
            clock=lambda: self.now,
        )

    def handle(self, request):
        if request.url.host == "data.iana.org":
            self.bootstraps += 1
            services = BOOTSTRAP[request.url.path]
            return httpx.Response(self.bootstrap_status, json={"services": services})
        self.queries.append(str(request.url))
        return self.responses.pop(0)

    async def lookup(self, value):
        return await self.connector.lookup(validate_indicator(value))


def domain(days):
    date = (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).isoformat()
    return httpx.Response(200, json={"events": [
        {"eventAction": "last changed", "eventDate": "2020-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": date},
    ]})


def moved(location):
    return httpx.Response(302, headers={"Location": location})


@pytest.mark.parametrize(
    ("value", "queried"),
    [
        ("a.b.evil.example", "evil.example"),
        ("www.evil.co.uk", "evil.co.uk"),
        ("https://user.evil.example:8443/secret?token=1", "evil.example"),
    ],
)
async def test_only_the_registered_domain_is_sent(value, queried):
    registry = Registry(domain(12))
    result = await registry.lookup(value)

    assert registry.queries == [f"https://registry.test/v1/domain/{queried}"]
    assert result.facts.registered_domain == queried
    assert (result.facts.domain_age_days, result.facts.recently_registered) == (12, True)
    assert result.is_malicious is None


@pytest.mark.parametrize(("days", "is_new"), [(29, True), (30, False), (4000, False)])
async def test_new_domain_threshold(days, is_new):
    assert (await Registry(domain(days)).lookup("evil.example")).facts.recently_registered is is_new


@pytest.mark.parametrize(
    "value", ["user.github.io", "co.uk", "evil.insecure", "evil.unknown-tld"]
)
async def test_names_without_a_meaningful_age_are_not_queried(value):
    registry = Registry()
    result = await registry.lookup(value)

    assert (result.status, result.facts, registry.queries) == (SourceStatus.OK, None, [])
    assert result.note


async def test_missing_record_or_date_gives_no_age():
    for response in (httpx.Response(404), httpx.Response(200, json={"events": "bad"})):
        result = await Registry(response).lookup("evil.example")
        assert (result.status, result.facts) == (SourceStatus.OK, None)


async def test_address_uses_the_most_specific_registry_and_maps_the_owner():
    registry = Registry(httpx.Response(200, json={
        "name": "EXAMPLE-NET",
        "country": "NL",
        "entities": [
            {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse desk"]]]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"], ["fn", {}, "text", "Example\u202e Hosting\n"],
            ]]},
        ],
    }))
    facts = (await registry.lookup("198.51.100.23")).facts

    assert registry.queries == ["https://ripe.test/ip/198.51.100.23"]
    assert (facts.network_owner, facts.network_name, facts.country) == (
        "Example Hosting", "EXAMPLE-NET", "NL"
    )


def registrant(handle, name, kind):
    return {"handle": handle, "roles": ["registrant"], "vcardArray": [
        "vcard", [["fn", {}, "text", name], ["kind", {}, "text", kind]]
    ]}


@pytest.mark.parametrize(
    ("entities", "owner"),
    [
        # Order seen in a live RIPE answer: the maintainer account comes first.
        ([registrant("A10-MNT", "A10-MNT", "individual"),
          registrant("ORG-A10", "Artikel10 e.V.", "org")], "Artikel10 e.V."),
        ([registrant("P1", "Jane Doe", "individual"),
          registrant("ORG-1", "Example Ltd", "org")], "Example Ltd"),
        ([registrant("P1", "Jane Doe", "individual")], "Jane Doe"),
        ([registrant("A10-MNT", "A10-MNT", "individual")], None),
    ],
)
async def test_owner_is_the_organization_not_a_maintainer_account(entities, owner):
    registry = Registry(httpx.Response(200, json={"entities": entities}))
    assert (await registry.lookup("198.51.100.23")).facts.network_owner == owner


@pytest.mark.parametrize(
    "address",
    [
        ["adr", {"label": "1 Main St\nTown\nUnited States"}, "text", ["", "", "", "", "", "", ""]],
        ["adr", {}, "text", ["", "", "1 Main St", "Town", "", "", "United States"]],
    ],
)
async def test_country_falls_back_to_the_owner_address(address):
    registry = Registry(httpx.Response(200, json={"entities": [
        {"roles": ["registrant"],
         "vcardArray": ["vcard", [["fn", {}, "text", "Org"], address]]},
    ]}))
    assert (await registry.lookup("http://198.51.100.23/x")).facts.country == "United States"


async def test_redirects_are_followed_only_between_registries():
    allowed = Registry(moved("https://ripe.test/ip/198.18.0.1"), httpx.Response(200, json={}))
    assert (await allowed.lookup("198.8.8.8")).status == SourceStatus.OK
    assert allowed.queries == ["https://arin.test/ip/198.8.8.8", "https://ripe.test/ip/198.18.0.1"]

    for target in ("https://attacker.test/", "http://ripe.test/", "https://ripe.test@evil.test/"):
        refused = Registry(moved(target))
        assert (await refused.lookup("198.8.8.8")).error_code == ErrorCode.SOURCE_UNAVAILABLE
        assert len(refused.queries) == 1

    loop = Registry(*[moved("https://arin.test/ip/198.8.8.8")] * 9)
    assert (await loop.lookup("198.8.8.8")).error_code == ErrorCode.SOURCE_UNAVAILABLE
    assert len(loop.queries) == 4


async def test_registry_lists_are_reused_and_survive_a_failed_refresh():
    registry = Registry(*(domain(90) for _ in range(3)))
    await registry.lookup("a.example")
    await registry.lookup("b.example")
    assert registry.bootstraps == 3

    registry.now, registry.bootstrap_status = 90_000.0, 500
    assert (await registry.lookup("c.example")).facts.domain_age_days == 90


async def test_failed_first_download_is_an_error_and_is_retried_later():
    registry = Registry(domain(90), bootstrap_status=500)
    for _ in range(2):
        assert (await registry.lookup("a.example")).error_code == ErrorCode.SOURCE_UNAVAILABLE
    assert registry.bootstraps == 3

    registry.now, registry.bootstrap_status = 61.0, 200
    assert (await registry.lookup("a.example")).status == SourceStatus.OK


async def test_a_new_domain_is_shown_without_changing_the_risk():
    source = ContextSource(Registry(domain(1)).connector, frozenset({IndicatorType.DOMAIN}))
    report = await AnalysisService([StubConnector()], context=[source]).analyze("evil.example")
    plain = await AnalysisService([StubConnector()]).analyze("evil.example")

    assert report.context[0].facts.recently_registered is True
    assert (report.risk, report.score) == (plain.risk, plain.score)
