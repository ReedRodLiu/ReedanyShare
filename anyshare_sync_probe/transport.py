from __future__ import annotations

import json
import os
import shutil
from pathlib import Path, PurePosixPath
from typing import Dict, List, Protocol


class Transport(Protocol):
    """Small seam used by the probe state machine."""

    def ensure_layout(self) -> None: ...

    def write_bytes(self, relative_path: str, data: bytes) -> None: ...

    def read_bytes(self, relative_path: str) -> bytes: ...

    def exists(self, relative_path: str) -> bool: ...

    def list_files(self, relative_dir: str, suffix: str) -> List[str]: ...

    def doctor(self) -> Dict[str, object]: ...


def validate_relative_path(value: str) -> str:
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError(f"unsafe relative path: {value!r}")
    return str(path)


class LocalDirectoryTransport:
    """Local adapter retained as the deterministic protocol test harness."""

    REQUIRED_DIRS = (
        "protocol_v1/messages",
        "protocol_v1/acks",
        "protocol_v1/objects",
    )

    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().resolve()

    def ensure_layout(self) -> None:
        for relative_dir in self.REQUIRED_DIRS:
            self._path(relative_dir).mkdir(parents=True, exist_ok=True)

    def write_bytes(self, relative_path: str, data: bytes) -> None:
        path = self._path(relative_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        tmp_path.write_bytes(data)
        os.replace(tmp_path, path)

    def read_bytes(self, relative_path: str) -> bytes:
        return self._path(relative_path).read_bytes()

    def exists(self, relative_path: str) -> bool:
        return self._path(relative_path).is_file()

    def list_files(self, relative_dir: str, suffix: str) -> List[str]:
        directory = self._path(relative_dir)
        if not directory.exists():
            return []
        return [
            f"{validate_relative_path(relative_dir)}/{path.name}"
            for path in sorted(directory.iterdir())
            if path.is_file() and path.name.endswith(suffix)
        ]

    def doctor(self) -> Dict[str, object]:
        self.ensure_layout()
        return {
            "backend": "local-test-harness",
            "root": str(self.root),
            "readable": True,
            "required_dirs": list(self.REQUIRED_DIRS),
        }

    def reset(self) -> None:
        self._assert_safe_delete_target()
        if self.root.exists():
            shutil.rmtree(self.root)
        self.ensure_layout()

    def _path(self, relative_path: str) -> Path:
        safe_path = validate_relative_path(relative_path)
        return self.root.joinpath(*PurePosixPath(safe_path).parts)

    def _assert_safe_delete_target(self) -> None:
        if str(self.root) == self.root.anchor or self.root == Path.home() or len(self.root.parts) < 4:
            raise ValueError(f"refusing to delete unsafe transport root: {self.root}")


def encode_json(payload: Dict[str, object]) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def decode_json(data: bytes) -> Dict[str, object]:
    value = json.loads(data.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("JSON document must be an object")
    return value
