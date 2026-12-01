"""Tests of the RAG knowledge base. The index is built in a temporary folder.

Needs Chroma's embedding model, downloaded once on first use (about 80 MB).
"""
import json
from pathlib import Path

import pytest

from app.alert import AnalyzeRequest, TrimmedAlert, trim
from app.knowledge import MAX_PASSAGES, build_index, load_passages, query_text, retrieve

FIXTURES = Path(__file__).parent / "fixtures"

TECHNIQUE_RESPONSE = {
    "T1110": "block-source-ip",
    "T1059.001": "host-active-response",
    "T1190": "block-source-ip",
    "T1046": "block-source-ip",
    "T1053": "host-active-response",
    "T1543": "host-active-response",
    "T1548": "host-active-response",
    "T1565": "host-active-response",
    "T1071": "block-destination-ip",
}


@pytest.fixture(scope="module")
def index(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("chroma")
    assert build_index(path) == 12
    return path


def alert(description="", groups=(), mitre_ids=(), untrusted=None) -> TrimmedAlert:
    body = {
        "alert": {
            "id": "1.1",
            "rule": {"id": "1", "level": 5, "description": description, "groups": list(groups), "mitre": {"id": list(mitre_ids)}},
        }
    }
    trimmed = trim(AnalyzeRequest.model_validate(body))
    if untrusted:
        trimmed.untrusted.update(untrusted)
    return trimmed


def ids(passages: list[str]) -> list[str]:
    return [p.split("]")[0].lstrip("[") for p in passages]


def test_knowledge_files():
    passages = load_passages()
    techniques = {p.id: p for p in passages if p.kind == "technique"}
    responses = {p.id for p in passages if p.kind == "response"}
    assert set(techniques) == set(TECHNIQUE_RESPONSE)
    assert responses == {"block-source-ip", "block-destination-ip", "host-active-response"}
    for technique_id, passage in techniques.items():
        assert passage.meta["response"] == TECHNIQUE_RESPONSE[technique_id]
        assert passage.meta["source"].startswith("https://attack.mitre.org/techniques/")
        assert 50 <= len(passage.text.split()) <= 200


@pytest.mark.parametrize("technique", list(TECHNIQUE_RESPONSE))
def test_exact_lookup_of_each_use_case_technique(index, technique):
    passages = retrieve(alert(mitre_ids=[technique]), index)
    assert ids(passages) == [technique, TECHNIQUE_RESPONSE[technique]]


def test_sub_technique_falls_back_to_its_parent(index):
    assert ids(retrieve(alert(mitre_ids=["T1053.005"]), index)) == ["T1053", "host-active-response"]


def test_suricata_scan_without_technique_uses_semantic_search(index):
    body = json.loads((FIXTURES / "suricata_scan_86601.json").read_text(encoding="utf-8"))
    passages = retrieve(trim(AnalyzeRequest.model_validate(body)), index)
    assert ids(passages) == ["T1046", "block-source-ip"]


def test_unrelated_alert_gets_no_passage(index):
    assert retrieve(alert("Wazuh server started.", ["ossec"]), index) == []


def test_attacker_text_never_reaches_the_query(index):
    a = alert("Suricata: Alert - ET SCAN Suspicious inbound to MSSQL port 1433", untrusted={"full_log": "ssh brute force password guessing"})
    assert "brute" not in query_text(a)
    assert ids(retrieve(a, index))[0] == "T1046"


def test_at_most_max_passages(index):
    passages = retrieve(alert(mitre_ids=["T1110", "T1059.001", "T1071"]), index)
    assert len(passages) == MAX_PASSAGES


def test_missing_index_gives_no_passage(tmp_path):
    assert retrieve(alert(mitre_ids=["T1110"]), tmp_path / "empty") == []
