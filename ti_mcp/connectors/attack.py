"""MITRE ATT&CK lookups against a local STIX bundle: no network at query time."""

import asyncio
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
from typing import Any

from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.models import AttackSoftware, AttackTechnique, ErrorCode, TechniqueRef
from ti_mcp.domain.timestamps import parse_timestamp

logger = logging.getLogger(__name__)

_DESCRIPTION_LIMIT = 1500
_TECHNIQUE_STIX_ID = re.compile(r"attack-pattern--[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


@dataclass(frozen=True)
class AttackData:
    techniques: dict[str, AttackTechnique]
    # Keyed by id, name and alias, all normalized.
    software: dict[str, AttackSoftware]


def _software_key(name: str) -> str:
    """Sources write one family in many ways: `Agent Tesla`, `agent_tesla`, `AgentTesla`."""
    return "".join(character for character in name.casefold() if character.isalnum())


def load_attack_data(path: Path) -> AttackData:
    """Index a STIX bundle. Raises ServiceError when unusable."""
    try:
        with path.open(encoding="utf-8") as stream:
            bundle = json.load(stream)
        downloaded_at = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    except (OSError, ValueError) as exc:
        raise ServiceError(
            ErrorCode.SOURCE_UNAVAILABLE,
            "ATT&CK data is missing or unreadable; run ti-mcp-sync-attack",
        ) from exc

    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise ServiceError(
            ErrorCode.SOURCE_UNAVAILABLE,
            "ATT&CK data is not a STIX bundle; run ti-mcp-sync-attack",
        )

    techniques: dict[str, AttackTechnique] = {}
    for item in objects:
        technique = _to_technique(item, downloaded_at)
        if technique is None:
            continue
        current = techniques.get(technique.id)
        # An id can survive on a revoked object next to its live replacement.
        if current is None or current.revoked:
            techniques[technique.id] = technique
    items = [item for item in objects if isinstance(item, dict)]
    return AttackData(techniques, _index_software(items, techniques, downloaded_at))


def _mitre_reference(item: dict[str, Any]) -> dict[str, Any] | None:
    return next(
        (
            entry
            for entry in item.get("external_references") or []
            if isinstance(entry, dict)
            and entry.get("source_name") == "mitre-attack"
            and isinstance(entry.get("external_id"), str)
        ),
        None,
    )


def _is_live(item: dict[str, Any]) -> bool:
    return item.get("revoked") is not True and item.get("x_mitre_deprecated") is not True


def _index_software(
    items: list[dict[str, Any]],
    techniques: dict[str, AttackTechnique],
    downloaded_at: datetime,
) -> dict[str, AttackSoftware]:
    technique_ids = {
        item["id"]: reference["external_id"]
        for item in items
        if item.get("type") == "attack-pattern"
        and isinstance(item.get("id"), str)
        and _is_live(item)
        and (reference := _mitre_reference(item))
    }
    used: dict[object, set[str]] = defaultdict(set)
    for item in items:
        if (
            item.get("type") == "relationship"
            and item.get("relationship_type") == "uses"
            and _is_live(item)
            and item.get("target_ref") in technique_ids
        ):
            used[item.get("source_ref")].add(technique_ids[item["target_ref"]])

    software = []
    for item in items:
        reference = _mitre_reference(item)
        if item.get("type") not in ("malware", "tool") or reference is None or not _is_live(item):
            continue
        name = str(item.get("name", ""))
        software.append(AttackSoftware(
            id=reference["external_id"],
            name=name,
            type=item["type"],
            aliases=[
                alias for alias in item.get("x_mitre_aliases") or []
                if isinstance(alias, str) and alias != name
            ],
            description=str(item.get("description", ""))[:_DESCRIPTION_LIMIT],
            platforms=[p for p in item.get("x_mitre_platforms") or [] if isinstance(p, str)],
            techniques=[
                TechniqueRef(id=technique_id, name=techniques[technique_id].name)
                for technique_id in sorted(used[item.get("id")])
            ],
            url=reference.get("url") if isinstance(reference.get("url"), str) else None,
            data_modified=parse_timestamp(item.get("modified")),
            retrieved_at=downloaded_at,
        ))

    software.sort(key=lambda entry: entry.id)
    index: dict[str, AttackSoftware] = {}
    # Ids, then names, win over aliases: a few aliases are shared by two entries.
    for entry in software:
        index.setdefault(_software_key(entry.id), entry)
    for entry in software:
        index.setdefault(_software_key(entry.name), entry)
    for entry in software:
        for alias in entry.aliases:
            index.setdefault(_software_key(alias), entry)
    index.pop("", None)
    return index


def _to_technique(item: object, downloaded_at: datetime) -> AttackTechnique | None:
    if not isinstance(item, dict) or item.get("type") != "attack-pattern":
        return None
    reference = _mitre_reference(item)
    if reference is None:
        return None
    stix_id = item.get("id")
    return AttackTechnique(
        id=reference["external_id"],
        name=str(item.get("name", "")),
        description=str(item.get("description", ""))[:_DESCRIPTION_LIMIT],
        tactics=sorted(
            phase["phase_name"]
            for phase in item.get("kill_chain_phases") or []
            if isinstance(phase, dict)
            and phase.get("kill_chain_name") == "mitre-attack"
            and isinstance(phase.get("phase_name"), str)
        ),
        platforms=[p for p in item.get("x_mitre_platforms") or [] if isinstance(p, str)],
        url=reference.get("url") if isinstance(reference.get("url"), str) else None,
        deprecated=item.get("x_mitre_deprecated") is True,
        revoked=item.get("revoked") is True,
        stix_id=(
            stix_id
            if isinstance(stix_id, str) and _TECHNIQUE_STIX_ID.fullmatch(stix_id)
            else None
        ),
        data_created=parse_timestamp(item.get("created")),
        data_modified=parse_timestamp(item.get("modified")),
        retrieved_at=downloaded_at,
    )


class AttackCatalog:
    """Lazy catalog: the ~50 MB bundle is parsed off the event loop, once per version.

    The file is checked on each lookup, so running the sync command updates a
    live server. When a new file is unusable, the loaded data stays in service.
    """

    def __init__(self, stix_path: Path) -> None:
        self._path = stix_path
        self._data: AttackData | None = None
        self._version: tuple[int, int] | None = None
        self._lock = asyncio.Lock()

    async def get(self, technique_id: str) -> AttackTechnique | None:
        return (await self._current()).techniques.get(technique_id)

    async def find_software(self, name: str) -> AttackSoftware | None:
        """Exact match on an id, a name or an alias; case and separators are ignored."""
        return (await self._current()).software.get(_software_key(name))

    async def _current(self) -> AttackData:
        async with self._lock:
            version = await asyncio.to_thread(self._file_version)
            if self._data is None or (version is not None and version != self._version):
                try:
                    self._data = await asyncio.to_thread(load_attack_data, self._path)
                except ServiceError:
                    if self._data is None:
                        raise
                    logger.warning("attack_reload_failed")
                # Set after a failure too: a broken file is not parsed again on each lookup.
                self._version = version
            return self._data

    def _file_version(self) -> tuple[int, int] | None:
        try:
            status = self._path.stat()
        except OSError:
            return None
        return status.st_mtime_ns, status.st_size
