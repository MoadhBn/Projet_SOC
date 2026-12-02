"""Grouping of repeated alerts (BF-04).

Agreed with laptop 1 (``docs/integration-laptop1-laptop2.md``, section 4): alerts
with the same Wazuh rule and the same source address belong to one group (the
agent stands in for the source when the alert has none). A group stays open while
its alerts arrive less than ``GAP`` apart. State is kept in memory: a restart of
the API opens new groups, which only costs one more IRIS case.

Arrival time at the API is used rather than the alert's timestamp, so that a
late or wrongly dated alert cannot reopen or extend an old group.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Callable

from app.alert import TrimmedAlert

GAP = timedelta(minutes=10)


@dataclass
class _Group:
    last_seen: datetime
    count: int


@dataclass(frozen=True)
class GroupInfo:
    key: str
    new: bool
    count: int


def group_key(alert: TrimmedAlert) -> str:
    """Rule plus source address; the agent when there is no source address."""
    if alert.source_ip is not None:
        origin = alert.source_ip
    else:
        origin = f"agent-{alert.agent_id or 'unknown'}"
    return f"{alert.rule_id}|{origin}"


class Grouper:
    def __init__(self, gap: timedelta = GAP, clock: Callable[[], datetime] | None = None):
        self.gap = gap
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._groups: dict[str, _Group] = {}
        self._lock = Lock()

    def add(self, alert: TrimmedAlert) -> GroupInfo:
        key = group_key(alert)
        now = self.clock()
        with self._lock:
            self._forget_closed(now)
            group = self._groups.get(key)
            if group is None:
                self._groups[key] = _Group(last_seen=now, count=1)
                return GroupInfo(key=key, new=True, count=1)
            group.last_seen = now
            group.count += 1
            return GroupInfo(key=key, new=False, count=group.count)

    def _forget_closed(self, now: datetime) -> None:
        closed = [key for key, group in self._groups.items() if now - group.last_seen >= self.gap]
        for key in closed:
            del self._groups[key]
