"""Model access behind a small interface (ADR-0004, spec 010 AC-4, AC-13).

Requests and responses are plain dicts, so the cassette client can replay them
without the SDK and the extraction logic never depends on SDK types.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Protocol

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ModelError(Exception):
    """The API failed after the SDK's retries (exit 3)."""


class CassetteMissing(Exception):
    """Replay found no recorded response for this request (a test failure, never an API call)."""


class ModelClient(Protocol):
    def count_tokens(self, request: dict) -> int: ...
    def create(self, request: dict) -> dict: ...


def request_key(request: dict) -> str:
    return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AnthropicClient:
    """Official Python SDK; credentials resolve from the environment (never stored)."""

    def __init__(self) -> None:
        import anthropic

        self._anthropic = anthropic
        self._client = anthropic.Anthropic()

    def count_tokens(self, request: dict) -> int:
        keep = {k: request[k] for k in ("model", "system", "messages", "output_config") if k in request}
        try:
            return self._client.messages.count_tokens(**keep).input_tokens
        except self._anthropic.APIError as e:
            raise ModelError(f"token count failed: {e}") from e

    def create(self, request: dict) -> dict:
        try:
            resp = self._client.beta.messages.create(betas=[FALLBACK_BETA], **request)
        except self._anthropic.APIError as e:
            raise ModelError(f"model call failed: {e}") from e
        return resp.to_dict()


class CassetteClient:
    """Replays responses recorded by request hash. With `record`, wraps a real client."""

    def __init__(self, directory: Path, record: ModelClient | None = None) -> None:
        self.dir = directory
        self.record = record

    def _path(self, request: dict, kind: str) -> Path:
        return self.dir / f"{kind}-{request_key(request)[:16]}.json"

    def _replay(self, request: dict, kind: str):
        p = self._path(request, kind)
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))["response"]
        if self.record is None:
            raise CassetteMissing(f"no cassette {p.name} for this request")
        resp = self.record.count_tokens(request) if kind == "count" else self.record.create(request)
        self.dir.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"origin": "recorded from the API", "request": request, "response": resp},
                                indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return resp

    def count_tokens(self, request: dict) -> int:
        return int(self._replay(request, "count"))

    def create(self, request: dict) -> dict:
        return self._replay(request, "create")
