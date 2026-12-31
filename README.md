# Threat Intelligence MCP Server

A local MCP server that lets Claude qualify indicators of compromise (IOCs), typed in by hand or
extracted from real Wazuh alerts.

The server gathers evidence from AlienVault OTX, URLhaus, VirusTotal and MITRE ATT&CK, then applies explicit risk
rules. No LLM runs inside it: every result is deterministic and traceable, and Claude only chooses the
tool and writes the final summary. The server is passive and read-only, and it never contacts an
indicator directly.

- [Project status](#project-status)
- [Architecture](#architecture)
- [MCP tools](#mcp-tools)
- [Risk model](#risk-model)
- [Security properties](#security-properties)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [Tests](#tests)
- [Roadmap](#roadmap)

## Project status

| Component | Status |
| --- | --- |
| MCP server and the 14 tools | Run over stdio |
| ATT&CK sync and lookups | Run against the real MITRE bundle |
| OTX connector | Mapping checked on live responses for benign indicators |
| URLhaus connector | Tested with mocks based on the API documentation, not yet with a real key |
| VirusTotal connector | Mapping checked on live responses for a benign IP and the EICAR test file |
| InternetDB and Tor exit list | Mapping checked on live responses |
| RDAP registration data | Tested with mocks based on RFC 9083, not yet on live responses |
| Wazuh connector and IOC extraction | Tested with mocks. The sighting, grouping and triage queries also ran on OpenSearch 2.19 with the Wazuh 4.9 template and sample alerts, not yet against a real Wazuh indexer |
| Wazuh lab | Setup guide only, not yet validated on real VMs |

## Architecture

```mermaid
flowchart TD
    analyst([Security analyst]) --> claude[Claude Desktop<br/>MCP client + LLM]
    claude <-->|MCP over stdio| protocol

    subgraph server [ti-mcp: local Python process]
        protocol[Protocol layer<br/>server.py: 14 tools, structured errors]
        protocol --> domain[Domain layer<br/>validation, extraction, orchestration,<br/>correlation, risk, report]
        domain --> connectors[Connectors]
        connectors --> cache[(SQLite cache)]
        domain --> history[(SQLite history)]
        domain --> feedback[(Analyst feedback)]
        connectors --> stix[(ATT&CK STIX bundle)]
    end

    connectors -->|HTTPS, validated IOC only| otx[AlienVault OTX]
    connectors -->|HTTPS, validated IOC only| urlhaus[URLhaus]
    connectors -->|HTTPS GET, validated IOC only| vt[VirusTotal]
    connectors -->|HTTPS GET, validated IPv4 only| idb[Shodan InternetDB]
    connectors -->|HTTPS, list download, no IOC sent| tor[Tor exit list]
    connectors -->|HTTPS, validated IOC only| rdap[Domain and IP registries]
    connectors -->|HTTPS, _search only| indexer

    subgraph lab [Isolated Wazuh lab]
        win[Windows VM<br/>agent + Sysmon] --> manager[Wazuh manager<br/>rules to alerts]
        linux[Linux VM<br/>agent + auditd] --> manager
        manager --> indexer[Wazuh indexer]
    end
```

### Layers

| Layer | Location | Responsibility |
| --- | --- | --- |
| Communication | MCP over stdio | Local process, no network port opened |
| Protocol | `ti_mcp/server.py` | Declares the tools and turns every failure into a structured error |
| Domain | `ti_mcp/domain/` | Business logic, independent of MCP and testable on its own |
| Connectors | `ti_mcp/connectors/` | One adapter per external system, with sanitized errors |
| Storage | `ti_mcp/storage/` | SQLite cache with a TTL, the history of past verdicts, analyst feedback, and export files |

### Alert analysis flow

What happens when Claude calls `analyze_alert`:

1. **Read:** fetch the alert from the Wazuh indexer with a read-only search.
2. **Extract:** collect candidate IOCs from known alert fields, then search the raw log text for URLs,
   IPv4 addresses and SHA-256 hashes. URL query strings and fragments are removed.
3. **Validate:** type each candidate and discard internal or malformed values, recording the field and
   the reason.
4. **Enrich:** query every source in parallel, using the cache when possible, with a time limit per
   source.
5. **Correlate:** normalize tags, remove duplicates and detect disagreement between sources.
6. **Assess:** apply rules R1 to R4 to each IOC, adjust with R5 and R7, and compute the score, with
   uncertainty reported separately.
7. **Report:** return JSON with the alert reference, the origin field of each IOC, sources and dates,
   resolved ATT&CK techniques, overall risk and limits.

## MCP tools

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `analyze_indicator` | `value` | Full report for one IOC: sources, correlation, risk, uncertainty |
| `lookup_indicator` | `value`, `sources` (optional) | Per-source facts only, with no risk judgement |
| `get_indicator_history` | `value` | Whether an IOC is new here: past analyses, alerts and verdict changes |
| `mark_false_positive` | `value`, `reason` | Request to ignore the sources that now report an IOC as malicious |
| `allowlist_indicator` | `value`, `reason` | Request that a harmless IOC always gets a low risk |
| `list_analyst_feedback` | none | Pending and confirmed feedback |
| `get_attack_technique` | `technique_id` | ATT&CK technique from the local STIX data, such as `T1059.001` |
| `get_attack_software` | `name` | ATT&CK malware or tool by name, alias or id, such as `Emotet`, with its known techniques |
| `list_wazuh_alerts` | `limit` (1-100, default 20), `min_level` (0-16, default 3), `since_hours` (1-720, default 24) | Recent alerts, newest first, without raw logs |
| `analyze_alert` | `alert_id` | IOCs of one alert, enriched, with ATT&CK techniques, malware families and overall risk |
| `find_ioc_sightings` | `value`, `since_hours` (1-720, default 168) | Wazuh alerts that contain an IOC, counted per agent |
| `group_alerts` | `since_hours` (1-720, default 24), `window_minutes` (1-1440, default 60), `min_level` (0-16, default 3) | Recent alerts grouped into incidents |
| `triage_alerts` | `since_hours` (1-720, default 24), `top_n` (1-10, default 5), `min_level` (0-16, default 7) | The most severe recent alerts, analyzed and ranked by risk |
| `export_stix` | `value` or `alert_id`, `tlp` (`white`, `green`, `amber`, `red`, default `amber`) | STIX 2.1 file with the medium and high risk IOCs, saved locally |

Supported IOC types: IPv4, IPv6, domain, HTTP(S) URL and SHA-256.

Source names for `lookup_indicator` are `alienvault_otx`, `urlhaus` and `virustotal`, plus
the context sources `rdap` (IP addresses, domains and URLs), `shodan_internetdb` and `tor_exit_list` (IP
addresses).

### Context

Reports have a `context` list, from sources that need no key:

- **`rdap`, for domains and URLs:** registration date and age of the registered domain.
  `recently_registered` is true under 30 days, which is suspicious but not proof. Sites under a shared
  service such as `github.io` get no age, because the age of the service says nothing about them. Some
  country TLDs have no RDAP service.
- **`rdap`, for IP addresses:** owner and name of the network, and the country where it is registered. That
  is not always where the machine is.
- **`shodan_internetdb`:** open ports, hostnames and possible CVEs, from Shodan's weekly scan data. CVEs
  can be inferred from software versions, so they are not proof of a vulnerability. IPv4 only.
- **`tor_exit_list`:** whether the address is a current Tor exit. The whole list is downloaded, so the
  address is not sent to the Tor Project.

Context is never a verdict. It stays out of the correlation, the risk, the uncertainty and the `status` of
`analyze_indicator`, even when a context source fails.

InternetDB is free for non-commercial use. Set `INTERNETDB_ENABLED=false` if that does not fit yours.

### Correlation across alerts

- **Sightings.** An alert counts when its extracted IOCs include exactly the searched value. A domain is
  found in dedicated fields only, not in raw logs or inside URLs.
- **Incidents.** Two alerts are linked when they are at most `window_minutes` apart and share an external
  IOC, or the same agent and ATT&CK technique. The same agent alone does not link alerts. A shared
  harmless IOC, such as a public DNS server, does, unless it is allowlisted.
- **Triage.** The `top_n` alerts are chosen by Wazuh level, then date. They are ranked by risk, then lower
  uncertainty, then Wazuh level.
- **Malware families.** In `analyze_alert`, a tag from a source that reported a detection is matched to
  ATT&CK malware by exact name or alias. The report shows which of its known techniques are also in the
  alert. Tags under 4 characters are ignored, because `ps1` is also a malware name. This never changes
  the risk.

`find_ioc_sightings` and `group_alerts` query only the Wazuh indexer. They read the newest 500 alerts and
set `truncated: true` when there can be more.

### Example report

Shortened output of `analyze_indicator`:

```json
{
  "status": "partial",
  "indicator": { "type": "domain", "value": "threat.example" },
  "sources": [
    {
      "name": "alienvault_otx",
      "status": "ok",
      "source_reference": "pulse-123",
      "retrieved_at": "2026-11-02T22:15:10Z",
      "tags": ["botnet", "c2"],
      "is_malicious": true,
      "from_cache": false
    },
    {
      "name": "urlhaus",
      "status": "error",
      "retrieved_at": "2026-11-02T22:15:10Z",
      "error_code": "SOURCE_TIMEOUT"
    }
  ],
  "correlation": { "agreeing_sources": 1, "conflicts": [] },
  "risk": {
    "level": "medium",
    "rule": "R2",
    "explanation": "Exactly one source reports the indicator as malicious"
  },
  "uncertainty": { "level": "elevated", "reasons": ["1 source(s) unavailable"] },
  "limits": ["Passive threat-intelligence lookup only", "No direct contact with the indicator", "..."]
}
```

### Errors

Tools return expected failures as data, in the form `{"error": {"code": "...", "message": "..."}}`.
Messages never include provider responses or exception text.

| Code | Meaning |
| --- | --- |
| `INVALID_INPUT` | Malformed value, or an internal value that may not leave the machine |
| `UNSUPPORTED_TYPE` | Recognized but unsupported indicator, such as a CVE |
| `SOURCE_TIMEOUT` | A source did not answer in time |
| `SOURCE_RATE_LIMITED` | A source is rate limiting requests; `retry_after_seconds` says when to try again, if known |
| `SOURCE_AUTH_FAILED` | A source rejected the API key |
| `SOURCE_UNAVAILABLE` | A source failed, or Wazuh or ATT&CK is not configured |
| `ALERT_NOT_FOUND` | No Wazuh alert has this id |
| `TECHNIQUE_NOT_FOUND` | No ATT&CK technique has this id |
| `SOFTWARE_NOT_FOUND` | No ATT&CK malware or tool has this name, alias or id |
| `NOTHING_TO_EXPORT` | No IOC has a medium or high risk |
| `INTERNAL_ERROR` | Unexpected failure, with details only in the server logs |

## Risk model

Rules are checked in this order:

| Rule | Condition | Risk |
| --- | --- | --- |
| R1 | Two or more sources report the IOC as malicious | `high` |
| R2 | Exactly one source reports it as malicious | `medium` |
| R4 | No malicious report, but a source failed, reported weak detections, or no source gave a verdict | `indeterminate` |
| R3 | All sources answered, none reports it as malicious and at least one examined it and found it clean | `low` |

Two rules then adjust the level. Each step is listed in `risk.adjustments`, and `risk.rule` keeps the
starting rule. Both need at least one malicious report:

| Rule | Condition | Effect |
| --- | --- | --- |
| R5 | Every malicious report is dated, and older than 180 days | One level down |
| R7 | The IOC was seen on 3 or more Wazuh agents in the last 7 days | One level up |

- **R5 never leads to `low`.** The order is `high`, `medium`, `indeterminate`, `low`, so old evidence ends
  at `indeterminate` at worst. File hashes are exempt: a file does not change owner like an IP address.
- **R7 ignores unreported IOCs.** Common harmless addresses are seen on every machine. The count needs
  Wazuh. If it fails, uncertainty becomes `elevated` and the level does not move.
- **R6 is reserved** for known harmless services, which need a source such as GreyNoise.
- **Uncertainty is separate from risk.** It becomes `elevated` when a source is unavailable, sources
  disagree or a rate limit was reached.
- **Alert risk** is the highest risk among its IOCs, ranked `high`, `medium`, `indeterminate`, `low`.
  An alert with no external IOC is `indeterminate`, and so is a `low` alert with IOCs over the limit.
- **Unknown is not clean.** A source that holds no record of an IOC gives no verdict
  (`is_malicious: null`). Only VirusTotal engines that find nothing, or an OTX whitelist entry, count as
  a clean verdict.
- **VirusTotal verdict.** It counts as malicious when at least `VIRUSTOTAL_MALICIOUS_THRESHOLD`
  engines flag the IOC, and as not malicious when no engine flags it as malicious or suspicious. A few
  detections below the threshold give no verdict and set `suspicious: true`. The ratio of malicious
  engines is reported as `source_confidence`.
- **The Wazuh rule level is context only.** It never changes the risk.
- **A low risk is not proof of safety.** It only means these sources hold no malicious report.

### Score

`score.value` goes from 0 to 100 and helps to order IOCs of the same risk level. The level stays the
verdict. `score.contributions` lists every point:

| Contribution | Points |
| --- | --- |
| Malicious report from URLhaus / OTX / VirusTotal | 35 / 25 / 25 |
| Share of VirusTotal engines that flag the IOC | up to 20 |
| Stale report, as in R5 | half of that source's points |
| A few detections, below the threshold | 10 |
| Source examined it and found it clean | -10 |
| Malicious report, and seen on 3 or more machines | 15 |
| Alert from a machine in `CRITICAL_AGENTS`, alert score above 0 | 15 |

The score is `null` when no source gave a verdict, because a 0 would read as clean. The weights are chosen
by judgement, not measured on real incidents.

### Analyst feedback

`mark_false_positive` and `allowlist_indicator` only store a request. It has no effect until you confirm it
in a terminal:

```powershell
ti-mcp-feedback              # confirm or refuse each pending request
ti-mcp-feedback --list       # show confirmed feedback
ti-mcp-feedback --remove 3   # delete an entry
```

No MCP tool can confirm. Text in an alert could otherwise trick the LLM into allowlisting an attacker. The
review only runs in an interactive terminal, so do not give an AI agent a terminal to answer it.

| Feedback | Effect once confirmed |
| --- | --- |
| False positive | The sources that reported the IOC at request time count as not malicious, then the rules run as usual. A source that reports it later still counts |
| Allowlist | The risk is `low` with rule `ALLOWLIST`, whatever the sources say. The IOC no longer links alerts in `group_alerts` |

- Reports still show what every source said, and list the applied entries in `feedback`.
- An entry covers exactly one value: a domain does not include its subdomains or URLs.
- Entries do not expire. Remove an allowlisted IP address when its owner changes.
- If the feedback file cannot be read, analyses run without it, so a failure never lowers a risk.

### STIX export

`export_stix` analyzes one IOC or one alert and saves a STIX 2.1 file in `EXPORT_DIR`. The server sends it
nowhere: you review it, then import it into a tool that reads STIX 2.1, such as MISP.

- Only IOCs with a `medium` or `high` risk are exported, so other tools do not learn to block harmless ones.
- The file holds IOCs, the sources that report them, the score as `confidence`, and the ATT&CK techniques of
  the alert. Agent names, rule descriptions and raw logs are left out.
- A URL typed by hand is exported as typed, query string included. Check it for tokens before sharing.

### Local history

Each analysis is stored in a local SQLite file, separate from the cache. Reports have a `history` part that
describes the IOC before the current analysis: whether it is new, when it was first and last analyzed, in
how many alerts, and how its verdict changed. Only analyses by this server count, not every Wazuh alert.
An analysis with an unavailable source is counted, but its verdict is not kept.

The file keeps IOCs, alert ids and risk levels until you delete it. Set `HISTORY_ENABLED=false` to turn it
off.

## Security properties

- **Only validated public IOCs leave the machine.** Private, loopback and link-local addresses, plus
  names such as `.local`, `.internal` and `.lan`, are rejected before any external call. Agent and
  manager fields of an alert are never read for IOCs. List your own domains in `INTERNAL_DOMAINS`: a
  name such as `dc01.mycompany.com` cannot be recognized as internal otherwise.
- **URL query strings stay local.** They can hold tokens and e-mail addresses, so they are removed from
  URLs found in alerts. A URL typed by hand is sent as typed.
- **Third-party tags are bounded.** Each source keeps at most 25 tags of 100 characters.
- **Raw logs do not reach the LLM.** Alert text can be attacker-controlled, so it is only searched for
  IOCs. Tools return validated IOCs and a fixed set of sanitized fields. Rule descriptions and IOC values
  can still carry attacker-influenced text, so they must be treated as data.
- **Wazuh access is read-only.** The server only calls `_search`. Use the dedicated read-only account
  described in the lab guide. TLS verification cannot be turned off.
- **VirusTotal is queried, never fed.** Only existing reports are read with GET. URLs are never
  submitted for scanning and files are never uploaded, so a lookup does not make VirusTotal fetch the
  indicator or publish it as a new submission.
- **Registration lookups go to official registries only.** IANA's lists say which registry to ask, and
  redirects are followed only between those registries. The registry sees the registered domain, not the
  full host name or URL.
- **Malware links are dropped.** URLhaus sample download links are never included in reports.
- **One failing source never blocks the others.** The report gets status `partial` and names the error.
- **Secrets stay local.** Keys come from the environment or a git-ignored `.env`, and are excluded from
  the settings `repr`. Logs go to stderr as JSON and do not include request URLs.

## Getting started

### 1. Install

Requires Python 3.12 or newer.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### 2. Configure

```powershell
Copy-Item .env.example .env
```

Fill in `.env`. An OTX key comes from [otx.alienvault.com](https://otx.alienvault.com) and a URLhaus
Auth-Key from [auth.abuse.ch](https://auth.abuse.ch), and a VirusTotal key from
[virustotal.com](https://www.virustotal.com/gui/my-apikey). The server still starts without them: an
unconfigured source is not queried and is named in the `limits` of each report, so you can add each one
later.

### 3. Download the ATT&CK data

```powershell
ti-mcp-sync-attack
```

This downloads about 50 MB from MITRE, and only replaces the existing file once the new one is proven
valid. Run it again to update: a running server picks up the new file.

### 4. Connect Claude Desktop

Add the server to `claude_desktop_config.json`, using the path of your checkout, then restart Claude
Desktop. An example is in
[docs/claude_desktop_config.example.json](docs/claude_desktop_config.example.json).

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "C:\\path\\to\\mcp-threat-intelligence-server\\.venv\\Scripts\\ti-mcp.exe"
    }
  }
}
```

With an editable install, the server finds the checkout's `.env` from any working directory.

### 5. Set up the Wazuh lab (optional)

Follow [docs/wazuh-lab.md](docs/wazuh-lab.md) to build the VMs and create the read-only account. Manual
IOC analysis works without it.

### Example requests in Claude

- *Analyze the domain threat.example.*
- *List the Wazuh alerts of the last 24 hours at level 7 or above, then analyze the most severe one.*
- *What is ATT&CK technique T1059.001?*
- *Which machines have seen 198.51.100.23 this week?*
- *Group the alerts of the last 24 hours into incidents.*
- *Triage today's 5 most severe alerts.*

## Configuration

Settings are read from the process environment, then from `.env`. The process environment wins.

| Variable | Default | Purpose |
| --- | --- | --- |
| `OTX_API_KEY` | none | AlienVault OTX key |
| `OTX_BASE_URL` | `https://otx.alienvault.com/api/v1` | OTX endpoint, HTTPS only |
| `OTX_TIMEOUT_SECONDS` | `10` | OTX HTTP timeout |
| `URLHAUS_AUTH_KEY` | none | URLhaus Auth-Key |
| `URLHAUS_BASE_URL` | `https://urlhaus-api.abuse.ch/v1` | URLhaus endpoint, HTTPS only |
| `URLHAUS_TIMEOUT_SECONDS` | `10` | URLhaus HTTP timeout |
| `VIRUSTOTAL_API_KEY` | none | VirusTotal API v3 key |
| `VIRUSTOTAL_BASE_URL` | `https://www.virustotal.com/api/v3` | VirusTotal endpoint, HTTPS only |
| `VIRUSTOTAL_TIMEOUT_SECONDS` | `10` | VirusTotal HTTP timeout |
| `VIRUSTOTAL_MALICIOUS_THRESHOLD` | `3` | Malicious engine count that makes VirusTotal a positive source |
| `VIRUSTOTAL_REQUESTS_PER_MINUTE` | `4` | Local quota guard; excess lookups return `SOURCE_RATE_LIMITED`. `0` disables it |
| `INTERNETDB_ENABLED` | `true` | Look up IPv4 addresses in Shodan InternetDB |
| `INTERNETDB_BASE_URL` | `https://internetdb.shodan.io` | InternetDB endpoint, HTTPS only |
| `INTERNETDB_TIMEOUT_SECONDS` | `10` | InternetDB HTTP timeout |
| `TOR_EXIT_LIST_ENABLED` | `true` | Check IP addresses against the Tor exit list |
| `TOR_EXIT_LIST_URL` | `https://check.torproject.org/torbulkexitlist` | Exit list, HTTPS only |
| `TOR_EXIT_LIST_TIMEOUT_SECONDS` | `10` | Exit list HTTP timeout |
| `TOR_EXIT_LIST_TTL_SECONDS` | `3600` | How long one download of the list is used |
| `RDAP_ENABLED` | `true` | Look up domain age, network owner and country |
| `RDAP_BOOTSTRAP_URL` | `https://data.iana.org/rdap` | IANA lists of responsible registries, HTTPS only |
| `RDAP_TIMEOUT_SECONDS` | `10` | HTTP timeout of one registry request |
| `SOURCE_TIMEOUT_SECONDS` | `15` | Hard limit on one source lookup |
| `WAZUH_INDEXER_URL` | none | Indexer URL, such as `https://192.168.56.10:9200`, HTTPS only |
| `WAZUH_USERNAME` | none | Read-only indexer account |
| `WAZUH_PASSWORD` | none | Password of that account |
| `WAZUH_CA_BUNDLE` | system CAs | Path to the indexer's root CA |
| `WAZUH_ALERT_INDEX` | `wazuh-alerts-*` | Alert index pattern |
| `WAZUH_TIMEOUT_SECONDS` | `10` | Indexer HTTP timeout |
| `INTERNAL_DOMAINS` | none | Comma-separated domains that are never sent out, subdomains included |
| `MAX_ALERT_INDICATORS` | `10` | Most IOCs looked up per alert, at least 1; the excess is reported as `not_analyzed` |
| `CRITICAL_AGENTS` | none | Comma-separated Wazuh agent names or ids whose alerts score higher |
| `HISTORY_ENABLED` | `true` | Keep a local history of past verdicts |
| `HISTORY_DB_PATH` | `<data dir>/history.sqlite3` | History database path |
| `FEEDBACK_DB_PATH` | `<data dir>/feedback.sqlite3` | Analyst feedback database path |
| `EXPORT_DIR` | `<data dir>/exports` | Folder for STIX files |
| `TI_MCP_DATA_DIR` | `~/.ti-mcp` | Folder for the cache, history, feedback and ATT&CK bundle |
| `CACHE_DB_PATH` | `<data dir>/cache.sqlite3` | Cache database path |
| `CACHE_TTL_SECONDS` | `3600` | Cache lifetime; `0` disables the cache |
| `ATTACK_STIX_PATH` | `<data dir>/enterprise-attack.json` | ATT&CK bundle path |
| `TI_MCP_ENV_FILE` | none | Explicit path to the `.env` file |

Only successful answers are cached. A cached result keeps its original `retrieved_at` date and is marked
`from_cache: true`.

The free VirusTotal quota is 4 lookups per minute, less than the 10 IOCs one alert can hold. When it runs
out, the report summary says when to call again. Repeating the call completes the missing lookups, because
the first answers are cached.

## Project structure

```
ti_mcp/
├── server.py             MCP tools and application wiring
├── config.py             Settings, .env loading, JSON logging
├── attack_sync.py        ti-mcp-sync-attack command
├── feedback_review.py    ti-mcp-feedback command
├── domain/
│   ├── models.py         Input and report models
│   ├── errors.py         Sanitized service errors
│   ├── ports.py          Interfaces that connectors and storage implement
│   ├── timestamps.py     Provider timestamp parsing
│   ├── validation.py     IOC typing and rejection of internal values
│   ├── extraction.py     IOC extraction from Wazuh alerts
│   ├── analysis.py       Parallel source lookups and per-IOC reports
│   ├── alerts.py         Alert listing, alert-level analysis and triage
│   ├── export.py         Selection of the IOCs to export
│   ├── stix.py           STIX 2.1 bundle
│   ├── feedback.py       Effect of confirmed feedback on the evidence
│   ├── hunting.py        IOC sightings and alert grouping
│   ├── incidents.py      Rules that link alerts into incidents
│   ├── correlation.py    Normalization, deduplication, conflict detection
│   ├── risk.py           Rules R1 to R5 and R7, and uncertainty
│   └── scoring.py        Score from 0 to 100
├── connectors/
│   ├── base.py           Shared error result helper
│   ├── http.py           Shared HTTP requests and error mapping
│   ├── otx.py            AlienVault OTX
│   ├── urlhaus.py        URLhaus
│   ├── virustotal.py     VirusTotal API v3, read-only
│   ├── internetdb.py     Shodan InternetDB, IP context
│   ├── rdap.py           Domain age, network owner and country, as context
│   ├── tor.py            Tor exit list, IP context
│   ├── attack.py         ATT&CK catalog from local STIX data
│   └── wazuh.py          Wazuh indexer, read-only
└── storage/
    ├── cache.py          SQLite TTL cache and caching connector
    ├── history.py        SQLite history of past verdicts
    ├── feedback.py       SQLite store of analyst decisions
    └── exports.py        Export files
tests/
├── unit/                 One module at a time
├── integration/          Full flows through an in-memory MCP session
├── security/             Rejection of internal and unsafe values
└── golden/               Reference indicator cases
docs/
├── wazuh-lab.md          Lab build guide
└── claude_desktop_config.example.json
```

### Adding a threat-intelligence source

1. Create a connector in `ti_mcp/connectors/` with a `name` and an async
   `lookup(indicator) -> SourceResult`, as defined by `ThreatIntelConnector` in `domain/ports.py`.
   Use `request_json` from `connectors/http.py` for the HTTP call.
2. Add its settings class to `ti_mcp/config.py`. The connector receives only that section.
3. Return errors as a `SourceResult` with an `ErrorCode`, without provider details.
4. Add it to `build_connectors` in `ti_mcp/server.py`. Caching, time limits, correlation and risk rules
   then apply automatically.

## Tests

```powershell
python -m pytest
```

Tests use mock HTTP responses and do not contact external services, so they need no keys or lab.

CI runs the tests on Linux and Windows with the versions pinned in `uv.lock`, plus these checks:

```powershell
ruff check .
mypy
pip-audit --skip-editable
```

After changing a dependency in `pyproject.toml`, run `uv lock`.

## Roadmap

- Validate the connectors against a real Wazuh lab and a real URLhaus key
- MD5 and SHA-1 indicators
- Lab extension: web server and domain controller
- Rule R6: a known harmless service lowers the risk
- Keyless vulnerability sources: CISA KEV, EPSS, NVD
- Sources that need a key: ThreatFox, MalwareBazaar, AbuseIPDB, GreyNoise, and VirusTotal pivoting
- Direct export to a MISP or TheHive server, approved by a human
- PostgreSQL storage, and an authenticated HTTP transport if needed
- SOC integration, with actions validated by a human
