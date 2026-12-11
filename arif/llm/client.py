"""Unified async LLM client backed by litellm (OpenAI, Anthropic, local gateways)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model: str
    provider: str
    latency_ms: float
    raw: dict[str, Any]


class CompletionClient(Protocol):
    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.7,
        response_format: dict[str, str] | None = None,
        seed: int | None = None,
    ) -> LLMResponse:
        """Complete a chat request."""


class LLMClient:
    """Lazy litellm wrapper. Import failure is actionable, not silent."""

    def __init__(
        self,
        *,
        default_model: str,
        api_key: str | None = None,
        api_base: str | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        self.default_model = default_model
        self.api_key = api_key
        self.api_base = api_base
        self.timeout_s = timeout_s

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.7,
        response_format: dict[str, str] | None = None,
        seed: int | None = None,
    ) -> LLMResponse:
        try:
            import litellm
        except ImportError as exc:
            raise RuntimeError("LLM features require the optional dependency: pip install -e '.[llm]'") from exc

        started = time.perf_counter()
        kwargs: dict[str, Any] = {
            "model": model or self.default_model,
            "messages": messages,
            "temperature": temperature,
            "timeout": self.timeout_s,
        }
        if self.api_key:
            kwargs["api_key"] = self.api_key
        if self.api_base:
            kwargs["api_base"] = self.api_base
        if response_format is not None:
            kwargs["response_format"] = response_format
        if seed is not None:
            kwargs["seed"] = seed

        raw: Any = await litellm.acompletion(**kwargs)
        latency = (time.perf_counter() - started) * 1000.0
        choices = raw.get("choices", []) if isinstance(raw, dict) else []
        text = ""
        if choices and isinstance(choices, list):
            first = choices[0]
            if isinstance(first, dict):
                message = first.get("message", {})
                if isinstance(message, dict):
                    text = str(message.get("content", ""))
        if not text:
            raise RuntimeError("LLM returned an empty or malformed completion")
        provider = str(raw.get("provider", "litellm")) if isinstance(raw, dict) else "litellm"
        raw_dict = raw if isinstance(raw, dict) else {"response": str(raw)}
        return LLMResponse(
            text=text,
            model=str(kwargs["model"]),
            provider=provider,
            latency_ms=latency,
            raw=raw_dict,
        )


class StaticLLMClient:
    """Deterministic client for tests and offline pipeline validation."""

    def __init__(self, response_text: str, model: str = "static-test") -> None:
        self.response_text = response_text
        self.model = model
        self.calls: list[list[dict[str, str]]] = []

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.7,
        response_format: dict[str, str] | None = None,
        seed: int | None = None,
    ) -> LLMResponse:
        del temperature, response_format, seed
        self.calls.append(messages)
        return LLMResponse(
            text=self.response_text,
            model=model or self.model,
            provider="static",
            latency_ms=0.01,
            raw={"choices": [{"message": {"content": self.response_text}}]},
        )
