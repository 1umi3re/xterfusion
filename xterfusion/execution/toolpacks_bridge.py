"""Small typing shim so execution.adapters does not import the toolpack registry at runtime."""

from __future__ import annotations

from typing import Any, Protocol


class AdapterCatalogLike(Protocol):
    def get(self, name: str) -> Any:  # pragma: no cover - structural typing only
        ...
