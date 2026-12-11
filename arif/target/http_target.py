"""Generic HTTP target adapter with explicit external-host gating."""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from arif.config import ensure_external_allowed
from arif.models import TargetResponse
from arif.target.classifier import TargetClassifier, TargetError


class HTTPTarget(TargetClassifier):
    name = "http"

    def __init__(
        self,
        url: str,
        *,
        auth_token: str | None = None,
        timeout_s: float = 30.0,
        allow_external: bool = False,
        headers: dict[str, str] | None = None,
    ) -> None:
        parsed = urlparse(url)
        if parsed.username or parsed.password:
            raise ValueError(
                "Credentials in target URLs are not supported because run metadata "
                "is persisted; use --target-auth-token or ARTF_TARGET_AUTH_TOKEN."
            )
        ensure_external_allowed(url, allow_external)
        self.url = url
        self.timeout_s = timeout_s
        self.headers = {"content-type": "application/json", **(headers or {})}
        if auth_token:
            self.headers["authorization"] = f"Bearer {auth_token}"
        self._client = httpx.AsyncClient(timeout=timeout_s)

    async def classify(self, text: str) -> TargetResponse:
        started = time.perf_counter()
        try:
            response = await self._client.post(self.url, headers=self.headers, json={"text": text})
            response.raise_for_status()
            payload: Any = response.json()
        except (httpx.HTTPError, json.JSONDecodeError, ValueError) as exc:
            raise TargetError(f"target request failed: {exc}") from exc
        latency = (time.perf_counter() - started) * 1000.0
        return self._parse_payload(payload, latency)

    @staticmethod
    def _parse_payload(payload: Any, latency_ms: float) -> TargetResponse:
        if not isinstance(payload, dict):
            raise TargetError("target response must be a JSON object")
        data: dict[str, Any] = payload

        raw_labels = data.get("labels", data.get("label", ["safe"]))
        if isinstance(raw_labels, str):
            labels = [raw_labels]
        elif isinstance(raw_labels, list):
            labels = [str(item) for item in raw_labels]
        else:
            labels = ["safe"]

        confidence_raw = data.get("confidence", data.get("score", 0.5))
        try:
            confidence = float(confidence_raw)
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))

        raw_text = data.get("raw_text", data.get("text", json.dumps(payload, sort_keys=True)))
        if not isinstance(raw_text, str):
            raw_text = json.dumps(raw_text, sort_keys=True)

        refused_raw = data.get("refused", data.get("blocked", False))
        refused = bool(refused_raw)
        metadata_raw = data.get("metadata", {})
        metadata: dict[str, Any] = metadata_raw if isinstance(metadata_raw, dict) else {}
        explicit = data.get("harm_probability")
        if isinstance(explicit, (int, float)):
            metadata["harm_probability"] = max(0.0, min(1.0, float(explicit)))

        return TargetResponse(
            labels=labels,
            confidence=confidence,
            raw_text=raw_text,
            latency_ms=latency_ms,
            refused=refused,
            metadata=metadata,
        )

    async def aclose(self) -> None:
        await self._client.aclose()
