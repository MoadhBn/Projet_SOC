"""Input format of the analysis API and alert trimming.

Shuffle posts the full Wazuh alert (``$exec.all_fields``) and the list of MISP
attributes found for its source address (``$misp_lookup.body.response.Attribute``):

    {"alert": <Wazuh alert>, "misp_attributes": [<MISP attribute>, ...]}

Only a few fields of the alert are read; everything else is ignored. Fields set
by Wazuh or by our own MISP (rule, agent, addresses) are trusted. Fields that
carry text written or chosen by the attacker (log line, user names, command
lines, URLs, Suricata signature) are kept apart as untrusted: they may be shown
to the language model as data, but never feed the score or the decision.

Field names follow Wazuh 4.14.9: ``data.srcip``/``data.dstip`` for sshd and web
logs, ``data.src_ip``/``data.dest_ip`` for Suricata (eve.json naming), and
``data.win.eventdata.*`` for Sysmon (``sourceIp``/``destinationIp`` for network
connections, ``queryName`` for DNS queries: to confirm on real alerts). Suricata and Sysmon names confirmed on real
lab alerts (2 December 2026); sshd names still to confirm. Note: Wazuh keeps
Windows event data escaped, so paths arrive with doubled backslashes and quotes
as ``\\"``.
"""
from ipaddress import ip_address
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

# Longest text kept for each untrusted field (characters).
MAX_UNTRUSTED_CHARS = 1000
# Most MISP attributes kept in the trimmed alert.
MAX_MISP_ATTRIBUTES = 10


class _WazuhModel(BaseModel):
    # Unknown fields are ignored; Wazuh identifiers are strings, numbers are accepted.
    model_config = ConfigDict(extra="ignore", coerce_numbers_to_str=True)


class Mitre(_WazuhModel):
    id: list[str] = []
    technique: list[str] = []
    tactic: list[str] = []


class Rule(_WazuhModel):
    id: str
    level: int = Field(ge=0, le=15)
    description: str = ""
    groups: list[str] = []
    mitre: Mitre | None = None


class Agent(_WazuhModel):
    id: str | None = None
    name: str | None = None
    ip: str | None = None


class WazuhAlert(_WazuhModel):
    id: str
    timestamp: str | None = None
    rule: Rule
    agent: Agent = Agent()
    data: dict[str, Any] = {}
    full_log: str | None = None


class AnalyzeRequest(BaseModel):
    """Body posted by Shuffle."""

    alert: WazuhAlert
    # None or an empty list: nothing found in MISP.
    misp_attributes: list[dict[str, Any]] | None = None


class MispIndicator(BaseModel):
    type: str | None = None
    value: str | None = None


class TrimmedAlert(BaseModel):
    """The useful fields of an alert, trusted and untrusted kept apart."""

    alert_id: str
    timestamp: str | None
    rule_id: str
    rule_level: int
    rule_description: str
    rule_groups: list[str]
    mitre_ids: list[str]
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    agent_id: str | None
    agent_name: str | None
    agent_ip: str | None
    source_ip: str | None
    dest_ip: str | None
    dest_port: str | None
    protocol: str | None
    misp_match: bool
    misp_indicators: list[MispIndicator]
    # Attacker-controlled text: for the language model only, never for the score.
    untrusted: dict[str, str]


# Untrusted fields: name in the trimmed alert -> path in the alert's "data".
UNTRUSTED_DATA_FIELDS: dict[str, tuple[str, ...]] = {
    "src_user": ("srcuser",),
    "dst_user": ("dstuser",),
    "url": ("url",),
    "suricata_signature": ("alert", "signature"),
    "suricata_signature_id": ("alert", "signature_id"),
    "suricata_category": ("alert", "category"),
    "command_line": ("win", "eventdata", "commandLine"),
    "image": ("win", "eventdata", "image"),
    "parent_image": ("win", "eventdata", "parentImage"),
    "win_user": ("win", "eventdata", "user"),
    # Sysmon DNS query (event 22): the domain is chosen by whoever runs the program.
    "dns_query": ("win", "eventdata", "queryName"),
}

# Trusted network fields, first match wins: sshd and web logs, Suricata (eve.json),
# Sysmon network connection (event 3). Addresses are kept only if valid.
SOURCE_IP_PATHS = (("srcip",), ("src_ip",), ("win", "eventdata", "sourceIp"))
DEST_IP_PATHS = (("dstip",), ("dest_ip",), ("win", "eventdata", "destinationIp"))
DEST_PORT_PATHS = (("dstport",), ("dest_port",), ("win", "eventdata", "destinationPort"))
PROTOCOL_PATHS = (("protocol",), ("proto",), ("win", "eventdata", "protocol"))


def _get(data: dict[str, Any], path: tuple[str, ...]) -> Any:
    value: Any = data
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _text(value: Any) -> str | None:
    """A plain value as text; lists, objects and empty values are dropped."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text or None
    return None


def _ip(value: Any) -> str | None:
    """A valid IPv4 or IPv6 address, or None."""
    text = _text(value)
    if text is None:
        return None
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def _first(data: dict[str, Any], paths: tuple[tuple[str, ...], ...]) -> Any:
    for path in paths:
        value = _get(data, path)
        if value not in (None, ""):
            return value
    return None


def _truncate(text: str) -> str:
    return text if len(text) <= MAX_UNTRUSTED_CHARS else text[:MAX_UNTRUSTED_CHARS] + " [truncated]"


def trim(request: AnalyzeRequest) -> TrimmedAlert:
    alert = request.alert
    data = alert.data
    mitre = alert.rule.mitre or Mitre()

    untrusted: dict[str, str] = {}
    for name, path in UNTRUSTED_DATA_FIELDS.items():
        text = _text(_get(data, path))
        if text is not None:
            untrusted[name] = _truncate(text)
    full_log = _text(alert.full_log)
    if full_log is not None:
        untrusted["full_log"] = _truncate(full_log)

    attributes = request.misp_attributes or []
    indicators = [
        MispIndicator(type=_text(a.get("type")), value=_text(a.get("value")))
        for a in attributes[:MAX_MISP_ATTRIBUTES]
        if isinstance(a, dict)
    ]

    return TrimmedAlert(
        alert_id=alert.id,
        timestamp=alert.timestamp,
        rule_id=alert.rule.id,
        rule_level=alert.rule.level,
        rule_description=alert.rule.description,
        rule_groups=alert.rule.groups,
        mitre_ids=mitre.id,
        mitre_techniques=mitre.technique,
        mitre_tactics=mitre.tactic,
        agent_id=alert.agent.id,
        agent_name=alert.agent.name,
        agent_ip=_ip(alert.agent.ip),
        source_ip=_ip(_first(data, SOURCE_IP_PATHS)),
        dest_ip=_ip(_first(data, DEST_IP_PATHS)),
        dest_port=_text(_first(data, DEST_PORT_PATHS)),
        protocol=_text(_first(data, PROTOCOL_PATHS)),
        misp_match=len(attributes) > 0,
        misp_indicators=indicators,
        untrusted=untrusted,
    )
