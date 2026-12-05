"""Dataset provenance: hash linked records, linear ordering and lineage policy."""

from __future__ import annotations

import hashlib
import json
import re

ERROR = "invalid provenance chain"
STAGES = ("parse", "order", "verify", "policy", "materialize")
FIELDS = ("id", "parent", "parentDigest", "entity", "agent", "produced", "license")
HEX_CHARS = frozenset("0123456789abcdef")
ALLOWED_AGENTS = ("agent:curate", "agent:ingest", "agent:transform")
ALLOWED_LICENSES = ("CC-BY-4.0", "CC0-1.0", "MIT")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MAX_RECORDS = 16
MAX_TEXT = 64
MAX_TIME = 1000000000
ID_PATTERN = re.compile(r"rec-[0-9a-z]{1,12}")


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value):
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "lineage": [],
        "digest": "",
    }


def profile(policy=DEFAULT_POLICY):
    """Report the chain budget and the agent and license vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "agents": list(ALLOWED_AGENTS),
        "licenses": list(ALLOWED_LICENSES),
        "max_records": MAX_RECORDS,
        "stages": list(STAGES),
    }


def record_digest(record):
    """Hash one record over its defined field set."""
    if not isinstance(record, dict):
        raise ValueError(ERROR)
    body = {}
    for name in FIELDS:
        if name not in record:
            raise ValueError(ERROR)
        body[name] = record[name]
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def parse_chain(document):
    """Read every record and check identifiers, parents and hashes."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"name", "records"}:
        raise ValueError(ERROR)
    name = _text(document["name"])
    records = document["records"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError(ERROR)
    parsed = {}
    for item in records:
        if not isinstance(item, dict) or set(item) != set(FIELDS) | {"digest"}:
            raise ValueError(ERROR)
        ident = item["id"]
        if not isinstance(ident, str) or not ID_PATTERN.fullmatch(ident):
            raise ValueError(ERROR)
        if ident in parsed:
            raise ValueError(ERROR)
        parent = item["parent"]
        if parent is not None:
            if not isinstance(parent, str) or not ID_PATTERN.fullmatch(parent):
                raise ValueError(ERROR)
            if parent == ident:
                raise ValueError(ERROR)
        parent_digest = item["parentDigest"]
        if parent is None:
            if parent_digest != "":
                raise ValueError(ERROR)
        else:
            _hex(parent_digest)
        produced = item["produced"]
        if not isinstance(produced, int) or isinstance(produced, bool):
            raise ValueError(ERROR)
        if not 0 <= produced <= MAX_TIME:
            raise ValueError(ERROR)
        parsed[ident] = {
            "id": ident,
            "parent": parent,
            "parentDigest": parent_digest,
            "entity": _text(item["entity"]),
            "agent": _text(item["agent"]),
            "produced": produced,
            "license": _text(item["license"], 32),
            "digest": _hex(item["digest"]),
        }
    for ident, item in parsed.items():
        if item["parent"] is not None and item["parent"] not in parsed:
            raise ValueError(ERROR)
    state = {
        "state": "parsed",
        "name": name,
        "records": parsed,
    }
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def order_chain(parsed):
    """Require one root and a single path through every record."""
    if parsed.get("state") != "parsed":
        return parsed
    records = parsed["records"]
    roots = sorted(ident for ident, item in records.items() if item["parent"] is None)
    if len(roots) != 1:
        raise ValueError(ERROR)
    children = {}
    for ident, item in records.items():
        if item["parent"] is None:
            continue
        children.setdefault(item["parent"], []).append(ident)
    for parent, kids in children.items():
        if len(kids) > 1:
            raise ValueError(ERROR)
    order = [roots[0]]
    seen = {roots[0]}
    cursor = roots[0]
    while cursor in children:
        cursor = children[cursor][0]
        if cursor in seen:
            raise ValueError(ERROR)
        seen.add(cursor)
        order.append(cursor)
    if len(order) != len(records):
        raise ValueError(ERROR)
    state = dict(parsed)
    state["order"] = order
    state["state"] = "ordered"
    state["stage"] = "order"
    state["stages"] = list(STAGES[:2])
    return state


def verify_links(ordered):
    """Recompute every digest and check each parent hash link."""
    if ordered.get("state") != "ordered":
        return ordered
    records = ordered["records"]
    for ident in ordered["order"]:
        item = records[ident]
        if record_digest(item) != item["digest"]:
            raise ValueError(ERROR)
        parent = item["parent"]
        if parent is None:
            if item["parentDigest"] != "":
                raise ValueError(ERROR)
        else:
            if item["parentDigest"] != records[parent]["digest"]:
                raise ValueError(ERROR)
    state = dict(ordered)
    state["state"] = "verified"
    state["stage"] = "verify"
    state["stages"] = list(STAGES[:3])
    return state


def evaluate_policy(verified, policy=DEFAULT_POLICY):
    """Judge agents, licenses and the monotonic production timeline."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if verified.get("state") != "verified":
        return verified
    records = verified["records"]
    last = -1
    unknown = []
    for ident in verified["order"]:
        item = records[ident]
        if item["agent"] not in ALLOWED_AGENTS:
            raise ValueError(ERROR)
        if item["license"] not in ALLOWED_LICENSES:
            if policy == "strict":
                raise ValueError(ERROR)
            unknown.append(item["license"])
        if item["produced"] < last:
            raise ValueError(ERROR)
        last = item["produced"]
    state = dict(verified)
    state["unknown"] = sorted(set(unknown))
    final = records[verified["order"][-1]]
    state["digest"] = final["digest"]
    state["license"] = final["license"]
    state["policy"] = policy
    state["state"] = "cleared"
    state["stage"] = "policy"
    state["stages"] = list(STAGES[:4])
    return state


def run_chain(document, policy=DEFAULT_POLICY):
    """Walk parse, order, verify, policy and materialize over one chain."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_chain(document)
    except ValueError:
        return _reject("parse", "malformed_chain")
    try:
        ordered = order_chain(parsed)
    except ValueError:
        return _reject("order", "bad_lineage_shape")
    try:
        verified = verify_links(ordered)
    except ValueError:
        return _reject("verify", "digest_mismatch")
    try:
        cleared = evaluate_policy(verified, policy)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "materialized",
        "stage": "materialize",
        "reason": "",
        "stages": list(STAGES),
        "lineage": list(cleared["order"]),
        "digest": cleared["digest"],
        "license": cleared["license"],
        "unknown": list(cleared.get("unknown", [])),
        "policy": policy,
    }