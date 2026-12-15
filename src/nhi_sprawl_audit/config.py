"""Thresholds shared by the audit and the labelled-sample evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from nhi_sprawl_audit.constants import DEFAULT_SERVICE_PREFIXES


@dataclass(frozen=True)
class AuditConfig:
    reference_time: datetime
    stale_days: int = 90
    rotation_days: int = 90
    creation_skew: timedelta = timedelta(hours=24)
    max_secret_lifetime_days: int = 730
    service_prefixes: tuple[str, ...] = DEFAULT_SERVICE_PREFIXES
    extra_privileged_groups: frozenset[str] = frozenset()
    exclude: frozenset[str] = frozenset()

    @property
    def stale_after(self) -> timedelta:
        return timedelta(days=self.stale_days)

    @property
    def rotation_after(self) -> timedelta:
        return timedelta(days=self.rotation_days)

    @property
    def max_lifetime(self) -> timedelta:
        return timedelta(days=self.max_secret_lifetime_days)
