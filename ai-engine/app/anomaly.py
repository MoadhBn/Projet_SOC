"""Anomaly model: Isolation Forest on the activity of each machine.

Events (Wazuh JSON, from the alerts or archives index) are cut into windows of
WINDOW_MINUTES per agent. Each window becomes one row of features. One model per
agent is trained on windows of normal lab activity; a window is then scored
between 0 (normal) and 1 (very unusual), which feeds the anomaly component of
the score (15 points at most).

Network volume (brief) is approximated by the number of connections: none of
the lab's sources gives a byte count.

Any problem (no model, unknown agent, bad data) gives 0: a missing component
never adds points.
"""
import json
import math
import os
import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

ENGINE_DIR = Path(__file__).resolve().parent.parent
WINDOW_MINUTES = 10
MIN_TRAINING_WINDOWS = 30
RANDOM_STATE = 42

FEATURES = ["events", "auth_failures", "processes", "connections", "distinct_sources", "hour_sin", "hour_cos"]

AUTH_FAILURE_GROUPS = {"authentication_failed", "authentication_failures", "win_authentication_failed"}
WINDOWS_LOGON_FAILURE = "4625"
SYSMON_PROCESS_CREATION = "1"
SYSMON_NETWORK_CONNECTION = "3"

# Wazuh agent identifiers are numbers ("001"); anything else is refused, which
# also keeps model file names safe.
AGENT_ID = re.compile(r"\d{1,6}")


def models_path() -> Path:
    return Path(os.environ.get("SOC_MODELS_PATH", ENGINE_DIR / "models"))


def parse_timestamp(value: str) -> datetime:
    """Wazuh timestamps look like 2026-12-01T10:15:42.123+0000."""
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        moment = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def window_start(moment: datetime) -> datetime:
    moment = moment.astimezone(timezone.utc)
    return moment.replace(minute=moment.minute - moment.minute % WINDOW_MINUTES, second=0, microsecond=0)


def _get(event: dict, *path: str):
    value = event
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _event_id(event: dict) -> str | None:
    value = _get(event, "data", "win", "system", "eventID")
    return None if value is None else str(value)


def features(events: Iterable[dict], start: datetime) -> list[float]:
    """Feature row of one window of one agent."""
    counts = {"events": 0, "auth_failures": 0, "processes": 0, "connections": 0}
    sources: set[str] = set()
    for event in events:
        counts["events"] += 1
        event_id = _event_id(event)
        groups = set(_get(event, "rule", "groups") or [])
        if groups & AUTH_FAILURE_GROUPS or event_id == WINDOWS_LOGON_FAILURE:
            counts["auth_failures"] += 1
        if event_id == SYSMON_PROCESS_CREATION:
            counts["processes"] += 1
        if event_id == SYSMON_NETWORK_CONNECTION or "access.log" in str(event.get("location", "")):
            counts["connections"] += 1
        source = _get(event, "data", "srcip") or _get(event, "data", "src_ip")
        if source:
            sources.add(str(source))
    hour = start.hour + start.minute / 60
    return [
        counts["events"],
        counts["auth_failures"],
        counts["processes"],
        counts["connections"],
        len(sources),
        math.sin(2 * math.pi * hour / 24),
        math.cos(2 * math.pi * hour / 24),
    ]


def windows_by_agent(events: Iterable[dict]) -> dict[str, dict[datetime, list[float]]]:
    """Cut events into windows per agent: {agent id: {window start: feature row}}."""
    grouped: dict[str, dict[datetime, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for event in events:
        agent_id = _get(event, "agent", "id")
        timestamp = event.get("timestamp")
        if not agent_id or not timestamp:
            continue
        grouped[str(agent_id)][window_start(parse_timestamp(timestamp))].append(event)
    return {
        agent: {start: features(window, start) for start, window in sorted(windows.items())}
        for agent, windows in grouped.items()
    }


def to_unit(score_samples: float) -> float:
    """scikit-learn's score_samples is the opposite of the paper's anomaly score s
    (about 0.5 for normal points, close to 1 for anomalies). Map s to 0..1:
    0 up to 0.5, then linear to 1. Provisional, to calibrate on real data."""
    s = -score_samples
    return float(min(1.0, max(0.0, 2 * (s - 0.5))))


def _files(agent_id: str, directory: Path) -> tuple[Path, Path]:
    if not AGENT_ID.fullmatch(agent_id):
        raise ValueError(f"invalid agent id: {agent_id!r}")
    return directory / f"agent-{agent_id}.joblib", directory / f"agent-{agent_id}.json"


def train(agent_id: str, rows: list[list[float]], directory: Path | None = None, period: str = "") -> Path:
    """Train and save the model of one agent from windows of normal activity."""
    if len(rows) < MIN_TRAINING_WINDOWS:
        raise ValueError(f"{len(rows)} windows, at least {MIN_TRAINING_WINDOWS} needed")
    directory = directory or models_path()
    directory.mkdir(parents=True, exist_ok=True)
    model_file, note_file = _files(agent_id, directory)
    model = IsolationForest(random_state=RANDOM_STATE).fit(np.asarray(rows, dtype=float))
    joblib.dump(model, model_file)
    note = {
        "agent_id": agent_id,
        "features": FEATURES,
        "window_minutes": WINDOW_MINUTES,
        "training_windows": len(rows),
        "period": period,
        "scikit_learn": sklearn.__version__,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    note_file.write_text(json.dumps(note, indent=1), encoding="utf-8")
    return model_file


def load(agent_id: str, directory: Path | None = None) -> IsolationForest | None:
    """The agent's model, or None. Only files written by train() are ever loaded."""
    model_file, note_file = _files(agent_id, directory or models_path())
    if not model_file.exists() or not note_file.exists():
        return None
    note = json.loads(note_file.read_text(encoding="utf-8"))
    if note.get("scikit_learn") != sklearn.__version__ or note.get("features") != FEATURES:
        return None  # trained with another version or other features: retrain
    return joblib.load(model_file)


def score_row(model: IsolationForest, row: list[float]) -> float:
    return to_unit(model.score_samples(np.asarray([row], dtype=float))[0])


def anomaly_score(agent_id: str | None, events: Iterable[dict], start: datetime, directory: Path | None = None) -> float:
    """Anomaly score (0 to 1) of one agent's window; 0 on any problem."""
    try:
        if agent_id is None:
            return 0.0
        model = load(agent_id, directory)
        if model is None:
            return 0.0
        return score_row(model, features(events, window_start(start)))
    except Exception:
        return 0.0


def window_of(moment: datetime) -> tuple[datetime, datetime]:
    """Start and end of the window containing ``moment``."""
    start = window_start(moment)
    return start, start + timedelta(minutes=WINDOW_MINUTES)
