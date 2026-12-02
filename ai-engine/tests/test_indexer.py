"""Reading events from the Wazuh indexer, and their use for the anomaly score.

The indexer is replaced by httpx.MockTransport: no network, no real indexer.
"""
import json
import random
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import anomaly, indexer, main
from app.alert import AnalyzeRequest, trim

CONFIG = indexer.IndexerConfig(
    url="https://wazuh.indexer:9200", user="ai-engine-ro", password="not-a-secret", ca_file="root-ca.pem"
)
START = datetime(2026, 12, 2, 14, 31, 27, 934000, tzinfo=timezone.utc)
END = START + timedelta(minutes=10)


def answer(events, total=None, relation="eq"):
    total = len(events) if total is None else total
    return {"hits": {"total": {"value": total, "relation": relation}, "hits": [{"_source": e} for e in events]}}


def client_for(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), auth=(CONFIG.user, CONFIG.password))


def test_request_asks_for_one_agent_one_window_and_few_fields():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=answer([]))

    indexer.search_events("002", START, END, CONFIG, client_for(handler))
    assert seen["url"] == "https://wazuh.indexer:9200/wazuh-archives-4.x-*/_search"
    assert seen["auth"].startswith("Basic ")
    body = seen["body"]
    assert body["size"] == indexer.MAX_EVENTS
    assert body["track_total_hits"] is True
    assert body["_source"]["includes"] == indexer.SOURCE_FIELDS
    filters = body["query"]["bool"]["filter"]
    assert {"term": {"agent.id": "002"}} in filters
    assert {"range": {"timestamp": {"gte": "2026-12-02T14:31:27.934Z", "lt": "2026-12-02T14:41:27.934Z"}}} in filters


def test_events_are_returned():
    events = [{"timestamp": "2026-12-02T14:35:00.000+0000", "agent": {"id": "002"}}] * 3
    result = indexer.search_events("002", START, END, CONFIG, client_for(lambda r: httpx.Response(200, json=answer(events))))
    assert result.events == events
    assert result.total == 3
    assert result.truncated is False


def test_more_events_than_returned_is_flagged():
    events = [{"agent": {"id": "002"}}] * 2
    result = indexer.search_events(
        "002", START, END, CONFIG, client_for(lambda r: httpx.Response(200, json=answer(events, total=10000, relation="gte")))
    )
    assert result.truncated is True


@pytest.mark.parametrize(
    "handler",
    [
        lambda r: httpx.Response(401, json={"error": "unauthorized"}),
        lambda r: httpx.Response(200, text="not json"),
        lambda r: httpx.Response(200, json={"unexpected": True}),
    ],
)
def test_errors_give_none(handler):
    assert indexer.search_events("002", START, END, CONFIG, client_for(handler)) is None


def test_unreachable_indexer_gives_none():
    def handler(request):
        raise httpx.ConnectError("no route", request=request)

    assert indexer.search_events("002", START, END, CONFIG, client_for(handler)) is None


def test_not_configured_gives_none_without_request():
    calls = []
    client = client_for(lambda r: calls.append(r) or httpx.Response(200, json=answer([])))
    without_ca = indexer.IndexerConfig(url=CONFIG.url, user=CONFIG.user, password=CONFIG.password)
    assert indexer.search_events("002", START, END, without_ca, client) is None
    assert calls == []


@pytest.mark.parametrize("agent_id", ["", "abc", "002 OR 1=1", "1234567"])
def test_invalid_agent_id_gives_none(agent_id):
    calls = []
    client = client_for(lambda r: calls.append(r) or httpx.Response(200, json=answer([])))
    assert indexer.search_events(agent_id, START, END, CONFIG, client) is None
    assert calls == []


def test_configuration_from_environment(monkeypatch):
    monkeypatch.setenv("SOC_INDEXER_URL", "https://wazuh.indexer:9200")
    monkeypatch.setenv("SOC_INDEXER_USER", "ai-engine-ro")
    monkeypatch.setenv("SOC_INDEXER_PASSWORD", "x")
    monkeypatch.setenv("SOC_INDEXER_CA", "root-ca.pem")
    monkeypatch.setenv("SOC_INDEXER_INDEX", "wazuh-alerts-4.x-*")
    config = indexer.IndexerConfig.from_env()
    assert config.configured
    assert config.index == "wazuh-alerts-4.x-*"


# --- Anomaly component of /analyze --------------------------------------------


def powershell_alert():
    body = json.loads(open("tests/fixtures/powershell_encoded_92057.json", encoding="utf-8").read())
    return trim(AnalyzeRequest.model_validate(body))


def normal_rows(count=60, seed=1):
    rng = random.Random(seed)
    rows = []
    for i in range(count):
        start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc) + timedelta(minutes=10 * (i % 48))
        events = [{"data": {"win": {"system": {"eventID": "1"}}}}] * rng.randint(5, 15)
        events += [{"location": "EventChannel"}] * rng.randint(20, 40)
        rows.append(anomaly.features(events, start))
    return rows


def test_anomaly_for_reads_the_ten_minutes_before_the_alert(monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_MODELS_PATH", str(tmp_path))
    anomaly.train("002", normal_rows())
    storm = [{"data": {"win": {"system": {"eventID": "1"}}}, "agent": {"id": "002"}}] * 400
    calls = []

    def fake_search(agent_id, start, end):
        calls.append((agent_id, start, end))
        return indexer.SearchResult(events=storm, total=len(storm), truncated=False)

    monkeypatch.setattr(main.indexer, "search_events", fake_search)
    alert = powershell_alert()
    score = main.anomaly_for(alert)

    alert_time = datetime(2026, 12, 2, 14, 41, 27, 934000, tzinfo=timezone.utc)
    assert calls == [("002", alert_time - timedelta(minutes=10), alert_time + timedelta(milliseconds=1))]
    assert score == anomaly.anomaly_score("002", storm, alert_time - timedelta(minutes=10))
    assert 0.0 <= score <= 1.0


def test_no_model_means_no_indexer_query(monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_MODELS_PATH", str(tmp_path))
    calls = []
    monkeypatch.setattr(main.indexer, "search_events", lambda *a: calls.append(a))
    assert main.anomaly_for(powershell_alert()) == 0.0
    assert calls == []


def test_indexer_failure_gives_zero(monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_MODELS_PATH", str(tmp_path))
    anomaly.train("002", normal_rows())
    monkeypatch.setattr(main.indexer, "search_events", lambda *a: None)
    assert main.anomaly_for(powershell_alert()) == 0.0
