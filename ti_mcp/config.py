"""Environment-backed runtime configuration."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import sys
import traceback

from dotenv import load_dotenv

_REPO_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
_DEFAULT_DATA_DIR = Path.home() / ".ti-mcp"


def load_env_file() -> None:
    """Load `.env` without overriding the process environment.

    MCP clients such as Claude Desktop start the server from an arbitrary
    working directory, so the checkout's own `.env` is tried after the cwd.
    """
    explicit = os.getenv("TI_MCP_ENV_FILE")
    for candidate in ([Path(explicit)] if explicit else [Path.cwd() / ".env", _REPO_ENV_FILE]):
        if candidate.is_file():
            load_dotenv(candidate, override=False)
            return


def _positive_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive number")
    return value


def _non_negative_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a non-negative integer") from exc
    if value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _positive_int(name: str, default: int) -> int:
    value = _non_negative_int(name, default)
    if value == 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw not in {"true", "false", "1", "0"}:
        raise ValueError(f"{name} must be true or false")
    return raw in {"true", "1"}


def _optional_https_url(name: str) -> str | None:
    value = os.getenv(name, "").strip().rstrip("/")
    if value and not value.startswith("https://"):
        raise ValueError(f"{name} must use HTTPS")
    return value or None


def _https_url(name: str, default: str) -> str:
    return _optional_https_url(name) or default


def _secret(name: str) -> str | None:
    return os.getenv(name, "").strip() or None


@dataclass(frozen=True)
class OTXSettings:
    api_key: str | None = field(default=None, repr=False)
    base_url: str = "https://otx.alienvault.com/api/v1"
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "OTXSettings":
        return cls(
            api_key=_secret("OTX_API_KEY"),
            base_url=_https_url("OTX_BASE_URL", cls.base_url),
            timeout_seconds=_positive_float("OTX_TIMEOUT_SECONDS", cls.timeout_seconds),
        )


@dataclass(frozen=True)
class URLhausSettings:
    auth_key: str | None = field(default=None, repr=False)
    base_url: str = "https://urlhaus-api.abuse.ch/v1"
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "URLhausSettings":
        return cls(
            auth_key=_secret("URLHAUS_AUTH_KEY"),
            base_url=_https_url("URLHAUS_BASE_URL", cls.base_url),
            timeout_seconds=_positive_float("URLHAUS_TIMEOUT_SECONDS", cls.timeout_seconds),
        )


@dataclass(frozen=True)
class VirusTotalSettings:
    api_key: str | None = field(default=None, repr=False)
    base_url: str = "https://www.virustotal.com/api/v3"
    timeout_seconds: float = 10.0
    # Engines that must flag an IOC as malicious before VirusTotal counts as a positive source.
    malicious_threshold: int = 3
    # Client-side quota guard; the public API allows 4 requests per minute. 0 disables it.
    requests_per_minute: int = 4

    @classmethod
    def from_env(cls) -> "VirusTotalSettings":
        return cls(
            api_key=_secret("VIRUSTOTAL_API_KEY"),
            base_url=_https_url("VIRUSTOTAL_BASE_URL", cls.base_url),
            timeout_seconds=_positive_float("VIRUSTOTAL_TIMEOUT_SECONDS", cls.timeout_seconds),
            malicious_threshold=_positive_int(
                "VIRUSTOTAL_MALICIOUS_THRESHOLD", cls.malicious_threshold
            ),
            requests_per_minute=_non_negative_int(
                "VIRUSTOTAL_REQUESTS_PER_MINUTE", cls.requests_per_minute
            ),
        )


@dataclass(frozen=True)
class InternetDBSettings:
    enabled: bool = True
    base_url: str = "https://internetdb.shodan.io"
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "InternetDBSettings":
        return cls(
            enabled=_flag("INTERNETDB_ENABLED", cls.enabled),
            base_url=_https_url("INTERNETDB_BASE_URL", cls.base_url),
            timeout_seconds=_positive_float("INTERNETDB_TIMEOUT_SECONDS", cls.timeout_seconds),
        )


@dataclass(frozen=True)
class TorSettings:
    enabled: bool = True
    list_url: str = "https://check.torproject.org/torbulkexitlist"
    timeout_seconds: float = 10.0
    # How long one download of the exit list is used before a new one.
    ttl_seconds: int = 3600

    @classmethod
    def from_env(cls) -> "TorSettings":
        return cls(
            enabled=_flag("TOR_EXIT_LIST_ENABLED", cls.enabled),
            list_url=_https_url("TOR_EXIT_LIST_URL", cls.list_url),
            timeout_seconds=_positive_float("TOR_EXIT_LIST_TIMEOUT_SECONDS", cls.timeout_seconds),
            ttl_seconds=_positive_int("TOR_EXIT_LIST_TTL_SECONDS", cls.ttl_seconds),
        )


@dataclass(frozen=True)
class RDAPSettings:
    enabled: bool = True
    # IANA's lists of the registry responsible for each TLD and address block.
    bootstrap_url: str = "https://data.iana.org/rdap"
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "RDAPSettings":
        return cls(
            enabled=_flag("RDAP_ENABLED", cls.enabled),
            bootstrap_url=_https_url("RDAP_BOOTSTRAP_URL", cls.bootstrap_url),
            timeout_seconds=_positive_float("RDAP_TIMEOUT_SECONDS", cls.timeout_seconds),
        )


@dataclass(frozen=True)
class WazuhSettings:
    indexer_url: str | None = None
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    ca_bundle: str | None = None
    alert_index: str = "wazuh-alerts-*"
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "WazuhSettings":
        return cls(
            indexer_url=_optional_https_url("WAZUH_INDEXER_URL"),
            username=_secret("WAZUH_USERNAME"),
            password=_secret("WAZUH_PASSWORD"),
            ca_bundle=os.getenv("WAZUH_CA_BUNDLE", "").strip() or None,
            alert_index=os.getenv("WAZUH_ALERT_INDEX", "").strip() or cls.alert_index,
            timeout_seconds=_positive_float("WAZUH_TIMEOUT_SECONDS", cls.timeout_seconds),
        )


@dataclass(frozen=True)
class Settings:
    """Application settings. Each connector receives only its own section."""

    otx: OTXSettings = field(default_factory=OTXSettings)
    urlhaus: URLhausSettings = field(default_factory=URLhausSettings)
    virustotal: VirusTotalSettings = field(default_factory=VirusTotalSettings)
    internetdb: InternetDBSettings = field(default_factory=InternetDBSettings)
    tor: TorSettings = field(default_factory=TorSettings)
    rdap: RDAPSettings = field(default_factory=RDAPSettings)
    wazuh: WazuhSettings = field(default_factory=WazuhSettings)
    source_timeout_seconds: float = 15.0
    max_indicator_length: int = 2048
    max_alert_indicators: int = 10
    internal_domains: frozenset[str] = frozenset()
    # Agent names or ids, lower case.
    critical_agents: frozenset[str] = frozenset()
    history_enabled: bool = True
    history_path: Path = _DEFAULT_DATA_DIR / "history.sqlite3"
    feedback_path: Path = _DEFAULT_DATA_DIR / "feedback.sqlite3"
    export_dir: Path = _DEFAULT_DATA_DIR / "exports"
    cache_path: Path = _DEFAULT_DATA_DIR / "cache.sqlite3"
    cache_ttl_seconds: int = 3600
    attack_stix_path: Path = _DEFAULT_DATA_DIR / "enterprise-attack.json"

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(os.getenv("TI_MCP_DATA_DIR", "").strip() or _DEFAULT_DATA_DIR)
        return cls(
            otx=OTXSettings.from_env(),
            urlhaus=URLhausSettings.from_env(),
            virustotal=VirusTotalSettings.from_env(),
            internetdb=InternetDBSettings.from_env(),
            tor=TorSettings.from_env(),
            rdap=RDAPSettings.from_env(),
            wazuh=WazuhSettings.from_env(),
            source_timeout_seconds=_positive_float(
                "SOURCE_TIMEOUT_SECONDS", cls.source_timeout_seconds
            ),
            max_alert_indicators=_positive_int("MAX_ALERT_INDICATORS", cls.max_alert_indicators),
            internal_domains=frozenset(
                domain.strip(" .").lower()
                for domain in os.getenv("INTERNAL_DOMAINS", "").split(",")
                if domain.strip(" .")
            ),
            critical_agents=frozenset(
                agent.strip().casefold()
                for agent in os.getenv("CRITICAL_AGENTS", "").split(",")
                if agent.strip()
            ),
            history_enabled=_flag("HISTORY_ENABLED", cls.history_enabled),
            history_path=Path(
                os.getenv("HISTORY_DB_PATH", "").strip() or data_dir / "history.sqlite3"
            ),
            feedback_path=Path(
                os.getenv("FEEDBACK_DB_PATH", "").strip() or data_dir / "feedback.sqlite3"
            ),
            export_dir=Path(os.getenv("EXPORT_DIR", "").strip() or data_dir / "exports"),
            cache_path=Path(os.getenv("CACHE_DB_PATH", "").strip() or data_dir / "cache.sqlite3"),
            cache_ttl_seconds=_non_negative_int("CACHE_TTL_SECONDS", cls.cache_ttl_seconds),
            attack_stix_path=Path(
                os.getenv("ATTACK_STIX_PATH", "").strip() or data_dir / "enterprise-attack.json"
            ),
        )


def load_settings_or_exit() -> Settings:
    """Read the settings; a bad value ends the process with one readable line."""
    load_env_file()
    try:
        return Settings.from_env()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        for name in ("source", "status", "error_code", "from_cache", "duration_ms", "error_type"):
            if hasattr(record, name):
                event[name] = getattr(record, name)
        if record.exc_info and record.exc_info[2]:
            # Locations only: exception text can hold request URLs.
            event["trace"] = [
                f"{Path(frame.filename).name}:{frame.lineno}"
                for frame in traceback.extract_tb(record.exc_info[2])
            ]
        return json.dumps(event, separators=(",", ":"))


def configure_logging() -> None:
    # stdout carries the MCP stream: logs must only ever go to stderr.
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonLogFormatter())
    root_logger = logging.getLogger()
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)
    # httpx logs full request URLs at INFO, which would duplicate IOCs in logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
