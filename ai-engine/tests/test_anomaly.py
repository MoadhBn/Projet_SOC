"""Tests of the anomaly model, on synthetic data generated with a fixed seed.

Synthetic "normal" activity: daytime windows with a few dozen events, rare
authentication failures, about ten processes and fifteen connections. Real lab
activity, recorded after the joint session, will replace it.
"""
import json
import math
from datetime import datetime, timezone

import numpy as np
import pytest

from app.anomaly import (
    FEATURES,
    MIN_TRAINING_WINDOWS,
    anomaly_score,
    features,
    load,
    score_row,
    train,
    window_of,
    windows_by_agent,
)

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)


def hour(h: float) -> list[float]:
    return [math.sin(2 * math.pi * h / 24), math.cos(2 * math.pi * h / 24)]


def normal_rows(n: int, seed: int) -> list[list[float]]:
    rng = np.random.default_rng(seed)
    return [
        [rng.poisson(40), rng.poisson(0.3), rng.poisson(10), rng.poisson(15), int(rng.integers(1, 4)), *hour(rng.uniform(8, 20))]
        for _ in range(n)
    ]


def event(minute: int, **fields) -> dict:
    e = {"timestamp": f"2026-12-01T10:{minute:02d}:00.000+0000", "agent": {"id": "002"}}
    e.update(fields)
    return e


def sysmon(minute: int, event_id: str) -> dict:
    return event(minute, data={"win": {"system": {"eventID": event_id}}})


@pytest.fixture(scope="module")
def model_dir(tmp_path_factory):
    directory = tmp_path_factory.mktemp("models")
    train("002", normal_rows(200, seed=7), directory, period="synthetic")
    return directory


# Feature extraction


def test_features_of_a_window():
    events = [
        sysmon(1, "1"),
        sysmon(2, "1"),
        sysmon(3, "3"),
        event(4, location="/var/log/apache2/access.log", data={"srcip": "10.10.30.10"}),
        event(5, rule={"groups": ["sshd", "authentication_failed"]}, data={"srcip": "10.10.30.10"}),
        event(6, data={"win": {"system": {"eventID": "4625"}}, "src_ip": "10.10.30.11"}),
    ]
    row = dict(zip(FEATURES, features(events, T0)))
    assert row["events"] == 6
    assert row["processes"] == 2
    assert row["connections"] == 2
    assert row["auth_failures"] == 2
    assert row["distinct_sources"] == 2
    assert row["hour_sin"] == pytest.approx(math.sin(2 * math.pi * 10 / 24))


def test_events_are_cut_into_windows_per_agent():
    events = [event(1), event(9), event(10), event(25), {**event(2), "agent": {"id": "001"}}, {"agent": {"id": "003"}}]
    windows = windows_by_agent(events)
    assert set(windows) == {"001", "002"}
    starts = sorted(windows["002"])
    assert [s.minute for s in starts] == [0, 10, 20]
    assert [windows["002"][s][0] for s in starts] == [2, 1, 1]


def test_window_of():
    start, end = window_of(datetime(2026, 12, 1, 10, 17, 42, tzinfo=timezone.utc))
    assert (start.minute, end.minute) == (10, 20)


# Model


def test_training_needs_enough_windows(tmp_path):
    with pytest.raises(ValueError):
        train("002", normal_rows(MIN_TRAINING_WINDOWS - 1, seed=1), tmp_path)


def test_invalid_agent_id_is_refused(tmp_path):
    with pytest.raises(ValueError):
        train("../evil", normal_rows(50, seed=1), tmp_path)


def test_note_is_written(model_dir):
    note = json.loads((model_dir / "agent-002.json").read_text(encoding="utf-8"))
    assert note["features"] == FEATURES
    assert note["training_windows"] == 200


def test_scores_are_between_0_and_1(model_dir):
    model = load("002", model_dir)
    rows = normal_rows(100, seed=8) + [[5000, 4000, 3000, 3000, 200, *hour(3)]]
    assert all(0.0 <= score_row(model, r) <= 1.0 for r in rows)


def test_normal_activity_scores_low(model_dir):
    model = load("002", model_dir)
    scores = [score_row(model, r) for r in normal_rows(100, seed=8)]
    assert np.median(scores) < 0.1


def test_night_brute_force_scores_above_all_normal_windows(model_dir):
    model = load("002", model_dir)
    normal = [score_row(model, r) for r in normal_rows(100, seed=8)]
    brute_force = score_row(model, [400, 300, 10, 300, 1, *hour(3)])
    assert brute_force > max(normal)


def test_scores_are_reproducible(tmp_path):
    rows = normal_rows(100, seed=3)
    probe = [400, 300, 10, 300, 1, *hour(3)]
    a = score_row(load("002", train("002", rows, tmp_path / "a").parent), probe)
    b = score_row(load("002", train("002", rows, tmp_path / "b").parent), probe)
    assert a == b


def test_no_model_gives_zero(tmp_path):
    assert anomaly_score("002", [sysmon(1, "1")], T0, tmp_path) == 0.0


def test_unknown_or_missing_agent_gives_zero(model_dir):
    assert anomaly_score("009", [sysmon(1, "1")], T0, model_dir) == 0.0
    assert anomaly_score(None, [sysmon(1, "1")], T0, model_dir) == 0.0
    assert anomaly_score("../x", [sysmon(1, "1")], T0, model_dir) == 0.0


def test_model_of_another_version_is_not_loaded(model_dir, tmp_path):
    train("002", normal_rows(50, seed=2), tmp_path)
    note_file = tmp_path / "agent-002.json"
    note = json.loads(note_file.read_text(encoding="utf-8"))
    note["scikit_learn"] = "0.0.0"
    note_file.write_text(json.dumps(note), encoding="utf-8")
    assert load("002", tmp_path) is None
