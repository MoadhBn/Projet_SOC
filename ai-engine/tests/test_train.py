"""Training the anomaly models from the indexer (the indexer is replaced by a fake search)."""
import random
from datetime import datetime, timedelta, timezone

import pytest

from app import anomaly, indexer, train

START = datetime(2026, 12, 3, 20, 0, tzinfo=timezone.utc)
END = START + timedelta(hours=8)


def normal_search(seed=7, empty=(), truncated=(), fail_at=None):
    """Fake indexer: normal Windows activity, with chosen empty, cut or failing windows."""
    rng = random.Random(seed)
    calls = []

    def search(agent_id, start, end):
        calls.append((agent_id, start, end))
        index = int((start - START) / train.WINDOW)
        if index == fail_at:
            return None
        if index in empty:
            return indexer.SearchResult(events=[], total=0, truncated=False)
        events = [{"data": {"win": {"system": {"eventID": "1"}}}}] * rng.randint(5, 15)
        events += [{"location": "EventChannel"}] * rng.randint(20, 40)
        return indexer.SearchResult(events=events, total=len(events), truncated=index in truncated)

    search.calls = calls
    return search


@pytest.fixture(autouse=True)
def models_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_MODELS_PATH", str(tmp_path))
    return tmp_path


def test_windows_are_whole_and_aligned():
    starts = train.windows(datetime(2026, 12, 3, 20, 3, tzinfo=timezone.utc), datetime(2026, 12, 3, 20, 47, tzinfo=timezone.utc))
    assert [s.minute for s in starts] == [10, 20, 30]


def test_eight_hours_give_48_windows_and_one_query_each():
    search = normal_search()
    report = train.collect("002", START, END, search)
    assert report.windows == report.used == 48
    assert len(search.calls) == 48
    assert search.calls[0] == ("002", START, START + train.WINDOW)


def test_empty_and_cut_windows_are_left_out_and_counted():
    report = train.collect("002", START, END, normal_search(empty={0, 1, 2}, truncated={10}))
    assert report.used == 44
    assert report.empty == 3
    assert report.truncated == 1


def test_indexer_failure_stops_the_training():
    with pytest.raises(train.TrainingError):
        train.collect("002", START, END, normal_search(fail_at=5))


def test_run_trains_and_reports(models_dir):
    lines = []
    code = train.run(["002"], START, END, dry_run=False, search=normal_search(), out=lines.append)
    assert code == 0
    assert (models_dir / "agent-002.joblib").exists()
    assert anomaly.load("002") is not None
    assert lines[0].startswith("agent 002: 48 windows read, 48 used")
    assert any(line.startswith("  trained: agent-002.joblib") for line in lines)


def test_dry_run_trains_nothing(models_dir):
    code = train.run(["002"], START, END, dry_run=True, search=normal_search(), out=lambda line: None)
    assert code == 0
    assert not (models_dir / "agent-002.joblib").exists()


def test_too_few_windows_is_reported_not_trained(models_dir):
    lines = []
    short_end = START + timedelta(hours=2)  # 12 windows, 30 needed
    code = train.run(["002"], START, short_end, dry_run=False, search=normal_search(), out=lines.append)
    assert code == 1
    assert any("not trained" in line for line in lines)
    assert not (models_dir / "agent-002.joblib").exists()


@pytest.mark.parametrize("end", [START, START + timedelta(days=8)])
def test_bad_periods_are_refused(end):
    with pytest.raises(train.TrainingError):
        train.run(["002"], START, end, dry_run=True, search=normal_search(), out=lambda line: None)


def test_command_line(models_dir, capsys):
    code = train.main(["--agents", "002", "--start", "2026-12-03T20:00Z", "--end", "2026-12-04T04:00Z"], search=normal_search())
    assert code == 0
    assert "48 used" in capsys.readouterr().out


def test_command_line_refuses_bad_agent_id():
    with pytest.raises(SystemExit):
        train.main(["--agents", "../x", "--start", "2026-12-03T20:00Z", "--end", "2026-12-04T04:00Z"], search=normal_search())


def test_command_line_without_indexer_settings(monkeypatch, capsys):
    for name in ("SOC_INDEXER_URL", "SOC_INDEXER_USER", "SOC_INDEXER_PASSWORD", "SOC_INDEXER_CA"):
        monkeypatch.delenv(name, raising=False)
    code = train.main(["--agents", "002", "--start", "2026-12-03T20:00Z", "--end", "2026-12-04T04:00Z"])
    assert code == 2
    assert "indexer settings missing" in capsys.readouterr().err
