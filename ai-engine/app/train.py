"""Train the anomaly models from a recorded period of normal activity.

Reads each agent's events from the Wazuh indexer, one 10-minute window at a
time (each query stays far below the 10,000-event limit), builds the feature
rows and trains one Isolation Forest per agent (app.anomaly.train).

    .venv\\Scripts\\python -m app.train --env-file .env --agents 001 002 --start 2026-12-03T20:00Z --end 2026-12-04T04:00Z

Windows without any event are left out: during a recording they mean the agent
or the link was down, not that silence is normal. Windows cut by the 10,000-event
limit are left out too. Both are counted in the report. ``--dry-run`` reads and
reports without training.

Needs the indexer settings of app.indexer: ``--env-file .env`` loads them from
ai-engine/.env, as Uvicorn does for the API.
"""
import argparse
import statistics
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from app import anomaly, indexer

MAX_PERIOD = timedelta(days=7)  # archives are kept 7 days (interface file, section 3)
WINDOW = timedelta(minutes=anomaly.WINDOW_MINUTES)

Search = Callable[[str, datetime, datetime], "indexer.SearchResult | None"]


class TrainingError(Exception):
    pass


@dataclass
class AgentReport:
    agent_id: str
    windows: int = 0
    used: int = 0
    empty: int = 0
    truncated: int = 0
    events: int = 0
    rows: list[list[float]] = field(default_factory=list)

    def lines(self) -> list[str]:
        out = [
            f"agent {self.agent_id}: {self.windows} windows read, {self.used} used, "
            f"{self.empty} empty, {self.truncated} over the event limit, {self.events} events"
        ]
        if self.rows:
            for i, name in enumerate(anomaly.FEATURES[:5]):
                values = [row[i] for row in self.rows]
                out.append(
                    f"  {name:<17} min {min(values):g}  median {statistics.median(values):g}  max {max(values):g}"
                )
        return out


def parse_moment(text: str) -> datetime:
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def windows(start: datetime, end: datetime) -> list[datetime]:
    """Starts of the whole aligned windows inside [start, end)."""
    first = anomaly.window_start(start)
    if first < start.astimezone(timezone.utc):
        first += WINDOW
    out = []
    moment = first
    while moment + WINDOW <= end.astimezone(timezone.utc):
        out.append(moment)
        moment += WINDOW
    return out


def collect(agent_id: str, start: datetime, end: datetime, search: Search) -> AgentReport:
    report = AgentReport(agent_id)
    for window in windows(start, end):
        result = search(agent_id, window, window + WINDOW)
        if result is None:
            raise TrainingError(f"agent {agent_id}: the indexer did not answer for the window {window.isoformat()}")
        report.windows += 1
        report.events += len(result.events)
        if result.truncated:
            report.truncated += 1
        elif not result.events:
            report.empty += 1
        else:
            report.used += 1
            report.rows.append(anomaly.features(result.events, window))
    return report


def run(agents: list[str], start: datetime, end: datetime, dry_run: bool, search: Search, out=print) -> int:
    if end <= start:
        raise TrainingError("the end must be after the start")
    if end - start > MAX_PERIOD:
        raise TrainingError(f"period longer than {MAX_PERIOD.days} days")
    if not indexer.IndexerConfig.from_env().configured and search is indexer.search_events:
        raise TrainingError("indexer settings missing (SOC_INDEXER_URL, _USER, _PASSWORD, _CA)")
    period = f"{start.isoformat()}/{end.isoformat()}"
    failures = 0
    for agent_id in agents:
        report = collect(agent_id, start, end, search)
        for line in report.lines():
            out(line)
        if dry_run:
            continue
        try:
            path = anomaly.train(agent_id, report.rows, period=period)
        except ValueError as exc:
            out(f"  not trained: {exc}")
            failures += 1
            continue
        model = anomaly.load(agent_id)
        scores = sorted(anomaly.score_row(model, row) for row in report.rows)
        out(f"  trained: {path.name}; scores of the training windows: median {statistics.median(scores):.2f}, max {scores[-1]:.2f}")
    return 1 if failures else 0


def main(argv: list[str] | None = None, search: Search = indexer.search_events) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.train", description=__doc__.split("\n\n")[0])
    parser.add_argument("--agents", nargs="+", required=True, help="Wazuh agent identifiers, e.g. 001 002")
    parser.add_argument("--start", required=True, help="start of the normal period, ISO 8601 (UTC if no offset)")
    parser.add_argument("--end", required=True, help="end of the normal period, ISO 8601 (UTC if no offset)")
    parser.add_argument("--dry-run", action="store_true", help="read and report, do not train")
    parser.add_argument("--env-file", help="file of settings to load first, e.g. .env")
    args = parser.parse_args(argv)
    if args.env_file:
        from dotenv import load_dotenv

        if not load_dotenv(args.env_file):
            parser.error(f"no settings read from {args.env_file}")
    for agent_id in args.agents:
        if not anomaly.AGENT_ID.fullmatch(agent_id):
            parser.error(f"invalid agent identifier: {agent_id!r}")
    try:
        return run(args.agents, parse_moment(args.start), parse_moment(args.end), args.dry_run, search)
    except (TrainingError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
