"""Abstract base for cloud collectors."""
from __future__ import annotations
from abc import ABC, abstractmethod
from cloudsentinel.models.snapshot import Snapshot


class BaseCollector(ABC):
    @abstractmethod
    def collect(self) -> Snapshot:
        ...