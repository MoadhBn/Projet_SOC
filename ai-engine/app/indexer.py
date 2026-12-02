"""Read recent events of one agent from the Wazuh indexer (OpenSearch).

Used for the anomaly component: the events of the agent concerned in the last
WINDOW_MINUTES before an alert. Agreed with laptop 1 (``docs/integration-laptop1-
laptop2.md``, section 3): a read-only indexer user, the archives index
(``wazuh-archives-4.x-*``, every event) while normal activity is recorded and
during the scenarios, the indexer's certificate checked with Wazuh's root
certificate (never ``verify=False``).

Sources: Wazuh index template at v4.14.9 (``timestamp`` is a date,
``agent.id`` a keyword; the template covers ``wazuh-alerts-4.x-*`` and
``wazuh-archives-4.x-*``), Wazuh indexer API use cases (``POST /<index>/_search``
with basic authentication on port 9200), OpenSearch search API (``size``,
``_source``, ``track_total_hits``, ``hits.total``).

Any problem (not configured, unreachable, refused, bad answer) gives None: the
caller then scores the anomaly as 0, like an agent without a model.
"""
import os
import re
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

# Only the fields the anomaly features read (app.anomaly.features).
SOURCE_FIELDS = [
    "timestamp",
    "agent.id",
    "rule.groups",
    "location",
    "data.srcip",
    "data.src_ip",
    "data.win.system.eventID",
]
# OpenSearch returns at most 10,000 hits per search by default (index.max_result_window).
MAX_EVENTS = 10_000
AGENT_ID = re.compile(r"\d{1,6}")


@dataclass(frozen=True)
class IndexerConfig:
    url: str | None = None
    user: str | None = None
    password: str | None = None
    ca_file: str | None = None
    index: str = "wazuh-archives-4.x-*"
    timeout_s: float = 3.0

    @classmethod
    def from_env(cls) -> "IndexerConfig":
        return cls(
            url=os.environ.get("SOC_INDEXER_URL"),
            user=os.environ.get("SOC_INDEXER_USER"),
            password=os.environ.get("SOC_INDEXER_PASSWORD"),
            ca_file=os.environ.get("SOC_INDEXER_CA"),
            index=os.environ.get("SOC_INDEXER_INDEX", cls.index),
            timeout_s=float(os.environ.get("SOC_INDEXER_TIMEOUT", cls.timeout_s)),
        )

    @property
    def configured(self) -> bool:
        return all([self.url, self.user, self.password, self.ca_file])


@dataclass(frozen=True)
class SearchResult:
    events: list[dict]
    total: int
    truncated: bool  # more events matched than were returned


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def query_body(agent_id: str, start: datetime, end: datetime) -> dict:
    """Events of one agent with start <= timestamp < end, oldest first."""
    return {
        "size": MAX_EVENTS,
        "track_total_hits": True,
        "_source": {"includes": SOURCE_FIELDS},
        "sort": [{"timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"agent.id": agent_id}},
                    {"range": {"timestamp": {"gte": _iso(start), "lt": _iso(end)}}},
                ]
            }
        },
    }


def _client(config: IndexerConfig) -> httpx.Client:
    context = ssl.create_default_context(cafile=config.ca_file)
    return httpx.Client(verify=context, timeout=config.timeout_s, auth=(config.user, config.password))


def search_events(
    agent_id: str,
    start: datetime,
    end: datetime,
    config: IndexerConfig | None = None,
    client: httpx.Client | None = None,
) -> SearchResult | None:
    config = config or IndexerConfig.from_env()
    if not config.configured or not AGENT_ID.fullmatch(agent_id or ""):
        return None
    own_client = client is None
    try:
        client = client or _client(config)
        response = client.post(
            f"{config.url.rstrip('/')}/{config.index}/_search",
            json=query_body(agent_id, start, end),
        )
        response.raise_for_status()
        hits = response.json()["hits"]
        events = [hit["_source"] for hit in hits["hits"] if isinstance(hit.get("_source"), dict)]
        total = hits.get("total", {})
        count = int(total.get("value", len(events))) if isinstance(total, dict) else int(total)
        truncated = count > len(events) or (isinstance(total, dict) and total.get("relation") == "gte")
        return SearchResult(events=events, total=count, truncated=truncated)
    except Exception:
        return None
    finally:
        if own_client and client is not None:
            client.close()
