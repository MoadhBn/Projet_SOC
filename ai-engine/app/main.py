"""Analysis API: single entry point of the AI engine.

Two calls from Shuffle, as agreed with laptop 1 (``docs/integration-laptop1-laptop2.md``):

- ``POST /analyze`` (fast, no language model): trims the alert, groups it, computes
  the base score and returns ``level`` (base level), ``respond_before_llm`` and an
  ``analysis_id``. Called for every alert.
- ``POST /explain`` with that ``analysis_id`` (slow): asks the language model, adds
  the label's points to the stored base score and returns the explanation,
  ``level`` (final level) and ``respond``. Called only for a new group.

Flags are the strings ``"true"`` and ``"false"`` because Shuffle branches on them
with ``equals``. Every call except ``GET /health`` needs the ``X-API-Key`` header,
compared with the ``SOC_API_KEY`` environment variable (kept in ``ai-engine/.env``,
never committed). Without that variable the API refuses every protected call.
"""
import os
import secrets
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel

from app import anomaly, indexer
from app.alert import AnalyzeRequest, TrimmedAlert, trim
from app.explain import ExplainResult, explain
from app.grouping import GroupInfo, Grouper
from app.knowledge import retrieve
from app.scoring import Level, ScoreDetail, compute_score, level_for, respond, respond_before_llm, with_label

API_KEY_ENV = "SOC_API_KEY"
# Analyses kept for /explain; the oldest are forgotten first (Shuffle calls /explain
# within seconds, so this only bounds memory).
MAX_STORED_ANALYSES = 1000

Flag = Literal["true", "false"]

app = FastAPI(title="SOC IA analysis API", version="0.2.0")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
grouper = Grouper()


def require_api_key(key: str | None = Security(api_key_header)) -> None:
    expected = os.environ.get(API_KEY_ENV)
    if not expected:
        raise HTTPException(status_code=503, detail="API key not configured on the server")
    if key is None or not secrets.compare_digest(key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing API key", headers={"WWW-Authenticate": "APIKey"})


def flag(value: bool) -> Flag:
    return "true" if value else "false"


def anomaly_for(alert: TrimmedAlert) -> float:
    """Anomaly score (0 to 1) of the agent concerned.

    Scores the agent's events of the last WINDOW_MINUTES before the alert, read
    from the Wazuh indexer. 0 without a trained model for the agent (the indexer
    is then not queried), without indexer access, or on any error.
    """
    try:
        if alert.agent_id is None or anomaly.load(alert.agent_id) is None:
            return 0.0
        end = anomaly.parse_timestamp(alert.timestamp) if alert.timestamp else datetime.now(timezone.utc)
        start = end - timedelta(minutes=anomaly.WINDOW_MINUTES)
        # One millisecond past the alert, so that the alert's own event is counted.
        result = indexer.search_events(alert.agent_id, start, end + timedelta(milliseconds=1))
        if result is None:
            return 0.0
        return anomaly.anomaly_score(alert.agent_id, result.events, start)
    except Exception:
        return 0.0


# --- Stored analyses -------------------------------------------------------


@dataclass
class Analysis:
    alert: TrimmedAlert
    group: GroupInfo
    base: ScoreDetail
    explained: ExplainResult | None = None
    lock: Lock = field(default_factory=Lock)


class AnalysisStore:
    def __init__(self, max_size: int = MAX_STORED_ANALYSES):
        self.max_size = max_size
        self._items: OrderedDict[str, Analysis] = OrderedDict()
        self._lock = Lock()

    def add(self, analysis: Analysis) -> str:
        analysis_id = uuid.uuid4().hex
        with self._lock:
            self._items[analysis_id] = analysis
            while len(self._items) > self.max_size:
                self._items.popitem(last=False)
        return analysis_id

    def get(self, analysis_id: str) -> Analysis | None:
        with self._lock:
            return self._items.get(analysis_id)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


store = AnalysisStore()


# --- Answers ---------------------------------------------------------------


class Score(BaseModel):
    severity: float
    misp: float
    anomaly: float
    llm: float
    base: float
    final: float

    @classmethod
    def of(cls, detail: ScoreDetail) -> "Score":
        return cls(
            severity=round(detail.severity, 2),
            misp=round(detail.misp, 2),
            anomaly=round(detail.anomaly, 2),
            llm=round(detail.llm, 2),
            base=round(detail.base, 2),
            final=round(detail.total, 2),
        )


class AnalyzeResponse(BaseModel):
    analysis_id: str
    alert_id: str
    rule_id: str
    mitre_ids: list[str]
    agent_name: str | None
    source_ip: str | None
    dest_ip: str | None
    group_key: str
    new_group: Flag
    group_count: int
    score: Score
    level: Level  # level of the base score
    respond_before_llm: Flag


class ExplainRequest(BaseModel):
    analysis_id: str


class ExplainResponse(BaseModel):
    analysis_id: str
    model: str
    label: str | None
    summary: str | None
    justification: str | None
    error: str | None
    score: Score
    level: Level  # final level
    respond: Flag
    respond_before_llm: Flag
    total_s: float | None
    tokens_per_s: float | None


# --- Routes ----------------------------------------------------------------


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/analyze", dependencies=[Security(require_api_key)])
def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    alert = trim(request)
    base = compute_score(
        rule_level=alert.rule_level,
        misp_match=alert.misp_match,
        anomaly_score=anomaly_for(alert),
    )
    group = grouper.add(alert)
    analysis_id = store.add(Analysis(alert=alert, group=group, base=base))
    return AnalyzeResponse(
        analysis_id=analysis_id,
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        mitre_ids=alert.mitre_ids,
        agent_name=alert.agent_name,
        source_ip=alert.source_ip,
        dest_ip=alert.dest_ip,
        group_key=group.key,
        new_group=flag(group.new),
        group_count=group.count,
        score=Score.of(base),
        level=level_for(base.base),
        respond_before_llm=flag(respond_before_llm(base)),
    )


@app.post("/explain", dependencies=[Security(require_api_key)])
def explain_alert(request: ExplainRequest) -> ExplainResponse:
    analysis = store.get(request.analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Unknown analysis_id")

    # One model call per analysis, even if Shuffle retries.
    with analysis.lock:
        if analysis.explained is None:
            analysis.explained = explain(analysis.alert, retrieve(analysis.alert))
    result = analysis.explained

    explanation = result.explanation
    label = explanation.label if explanation else None
    final = with_label(analysis.base, label)
    return ExplainResponse(
        analysis_id=request.analysis_id,
        model=result.model,
        label=label.value if label else None,
        summary=explanation.summary if explanation else None,
        justification=explanation.justification if explanation else None,
        error=result.error,
        score=Score.of(final),
        level=level_for(final.total),
        respond=flag(respond(final)),
        respond_before_llm=flag(respond_before_llm(final)),
        total_s=result.total_s,
        tokens_per_s=result.tokens_per_s,
    )
