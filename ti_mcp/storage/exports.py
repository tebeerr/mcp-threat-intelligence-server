"""Writes export files to one local folder."""

from datetime import datetime
import json
from pathlib import Path
from typing import Any
import uuid


class ExportFolder:
    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def write(self, content: dict[str, Any], now: datetime) -> str:
        """The name is generated here, so no caller can choose or overwrite a file."""
        self._folder.mkdir(parents=True, exist_ok=True)
        path = self._folder / f"stix-{now:%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}.json"
        with path.open("x", encoding="utf-8") as output:
            json.dump(content, output, indent=2, ensure_ascii=False)
        return str(path.resolve())
