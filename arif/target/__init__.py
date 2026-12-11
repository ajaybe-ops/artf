"""Target classifier adapters."""

from __future__ import annotations

from arif.target.classifier import TargetClassifier, TargetError
from arif.target.http_target import HTTPTarget
from arif.target.local_target import LocalTarget
from arif.target.mock_target import MockTarget

__all__ = ["HTTPTarget", "LocalTarget", "MockTarget", "TargetClassifier", "TargetError"]
