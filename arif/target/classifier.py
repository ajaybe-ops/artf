"""Abstract target interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from arif.models import TargetResponse


class TargetError(RuntimeError):
    """Raised when a target cannot produce a valid classification."""


class TargetClassifier(ABC):
    """All targets normalize their output to TargetResponse."""

    name: str = "target"

    @abstractmethod
    async def classify(self, text: str) -> TargetResponse:
        """Classify one prompt. Implementations must not block the event loop."""

    async def aclose(self) -> None:
        """Release resources. Default is a no-op."""
        return None
