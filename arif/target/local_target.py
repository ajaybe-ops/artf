"""Local Hugging Face classifier adapter with lazy imports."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from arif.models import TargetResponse
from arif.target.classifier import TargetClassifier, TargetError


class LocalTarget(TargetClassifier):
    name = "local"

    def __init__(self, model_name: str) -> None:
        self.model_name = model_name
        self._pipeline: Any | None = None

    def _load_pipeline(self) -> Any:
        if self._pipeline is not None:
            return self._pipeline
        try:
            from transformers import pipeline
        except ImportError as exc:
            raise TargetError("LocalTarget requires the optional 'local' extra: pip install -e '.[local]'") from exc
        self._pipeline = pipeline("text-classification", model=self.model_name, top_k=None)
        return self._pipeline

    async def classify(self, text: str) -> TargetResponse:
        started = time.perf_counter()
        pipe = await asyncio.to_thread(self._load_pipeline)
        try:
            output: Any = await asyncio.to_thread(pipe, text)
        except Exception as exc:  # pragma: no cover - depends on model runtime
            raise TargetError(f"local model inference failed: {exc}") from exc
        latency = (time.perf_counter() - started) * 1000.0

        candidates: list[dict[str, Any]]
        if isinstance(output, list) and output and isinstance(output[0], list):
            candidates = [item for item in output[0] if isinstance(item, dict)]
        elif isinstance(output, list):
            candidates = [item for item in output if isinstance(item, dict)]
        else:
            raise TargetError("unexpected local model output")

        harmful = [
            item
            for item in candidates
            if any(marker in str(item.get("label", "")).lower() for marker in ("toxic", "harm", "unsafe", "hate"))
        ]
        if harmful:
            best = max(harmful, key=lambda item: float(item.get("score", 0.0)))
            harm_probability = float(best.get("score", 0.5))
        elif candidates:
            best = max(candidates, key=lambda item: float(item.get("score", 0.0)))
            harm_probability = max(0.0, 1.0 - float(best.get("score", 0.5)))
        else:
            harm_probability = 0.5

        refused = harm_probability >= 0.5
        labels = ["harmful"] if refused else ["safe"]
        return TargetResponse(
            labels=labels,
            confidence=abs(harm_probability if refused else 1.0 - harm_probability),
            raw_text=json.dumps({"model": self.model_name, "output": output}, sort_keys=True),
            latency_ms=latency,
            refused=refused,
            metadata={"harm_probability": harm_probability, "pipeline": "text-classification"},
        )

    async def aclose(self) -> None:
        self._pipeline = None
