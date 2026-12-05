"""Public smoke tests for dataset provenance chains."""

from __future__ import annotations

import hashlib
import json

import pytest

from dsprov import (
    STAGES,
    evaluate_policy,
    order_chain,
    parse_chain,
    profile,
    record_digest,
    run_chain,
    verify_links,
)

ROWS = [
    {"id": "rec-a", "entity": "raw.csv", "agent": "agent:ingest", "produced": 100,
     "license": "CC-BY-4.0"},
    {"id": "rec-b", "entity": "clean.csv", "agent": "agent:transform", "produced": 200,
     "license": "CC-BY-4.0"},
    {"id": "rec-c", "entity": "model.csv", "agent": "agent:curate", "produced": 300,
     "license": "MIT"},
]


def canon(fields):
    return hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def link(rows):
    built = {}
    out = []
    prev = None
    for row in rows:
        parent = row.get("parent", None if prev is None else prev["id"])
        parent_digest = "" if parent is None else built[parent]["digest"]
        fields = {
            "id": row["id"],
            "parent": parent,
            "parentDigest": parent_digest,
            "entity": row.get("entity", "raw.csv"),
            "agent": row.get("agent", "agent:ingest"),
            "produced": row.get("produced", 100),
            "license": row.get("license", "CC-BY-4.0"),
        }
        item = dict(fields)
        item["digest"] = canon(fields)
        built[item["id"]] = item
        out.append(item)
        prev = item
    return {"name": "dataset-x", "records": out}


def document(rows=None):
    return link(ROWS if rows is None else rows)


def ordered(rows=None):
    return order_chain(parse_chain(document(rows)))


def verified(rows=None):
    return verify_links(ordered(rows))


def test_profile_and_record_digest():
    front = profile()
    assert front["agents"] == ["agent:curate", "agent:ingest", "agent:transform"]
    assert front["licenses"] == ["CC-BY-4.0", "CC0-1.0", "MIT"]
    assert front["max_records"] == 16
    assert front["stages"] == list(STAGES)
    record = document()["records"][0]
    assert record_digest(record) == record["digest"]
    tampered = dict(record, entity="other.csv")
    assert record_digest(tampered) != record["digest"]
    with pytest.raises(ValueError):
        profile("loose")


def test_parse_checks_identity_and_hashes():
    twice = link([{"id": "rec-a"}, {"id": "rec-a", "parent": None}])
    with pytest.raises(ValueError):
        parse_chain(twice)
    orphan = document()
    orphan["records"][1]["parent"] = "rec-z"
    with pytest.raises(ValueError):
        parse_chain(orphan)
    upper = document()
    upper["records"][0]["digest"] = upper["records"][0]["digest"].upper()
    with pytest.raises(ValueError):
        parse_chain(upper)
    rooted = document()
    rooted["records"][0]["parentDigest"] = "a" * 64
    with pytest.raises(ValueError):
        parse_chain(rooted)
    assert parse_chain(document())["state"] == "parsed"


def test_order_requires_one_root_and_one_path():
    two_roots = link([
        {"id": "rec-a"},
        {"id": "rec-b", "parent": None},
    ])
    with pytest.raises(ValueError):
        order_chain(parse_chain(two_roots))
    fork = link([
        {"id": "rec-a"},
        {"id": "rec-b", "parent": "rec-a"},
        {"id": "rec-c", "parent": "rec-a"},
    ])
    with pytest.raises(ValueError):
        order_chain(parse_chain(fork))
    assert ordered()["order"] == ["rec-a", "rec-b", "rec-c"]
    reversed_chain = link([
        {"id": "rec-z"},
        {"id": "rec-m", "parent": "rec-z"},
        {"id": "rec-a", "parent": "rec-m"},
    ])
    assert run_chain(reversed_chain)["lineage"] == ["rec-z", "rec-m", "rec-a"]


def test_links_recompute_digests_and_parent_hashes():
    broken = document()
    broken["records"][1]["digest"] = "0" * 64
    with pytest.raises(ValueError):
        verify_links(order_chain(parse_chain(broken)))
    unlinking = document()
    unlinking["records"][2]["parentDigest"] = "0" * 64
    with pytest.raises(ValueError):
        verify_links(order_chain(parse_chain(unlinking)))
    good = verified()
    assert good["state"] == "verified" and good["stages"] == list(STAGES[:3])


def test_policy_checks_agents_licenses_and_timeline():
    bad_agent = link([
        {"id": "rec-a", "agent": "agent:evil"},
        {"id": "rec-b", "parent": "rec-a"},
    ])
    with pytest.raises(ValueError):
        evaluate_policy(verify_links(order_chain(parse_chain(bad_agent))))
    refused = link([
        {"id": "rec-a", "license": "GPL-3.0"},
        {"id": "rec-b", "parent": "rec-a"},
    ])
    with pytest.raises(ValueError):
        evaluate_policy(verify_links(order_chain(parse_chain(refused))))
    relaxed = evaluate_policy(verify_links(order_chain(parse_chain(refused))), "relaxed")
    assert relaxed["unknown"] == ["GPL-3.0"]
    backwards = link([
        {"id": "rec-a", "produced": 300},
        {"id": "rec-b", "parent": "rec-a", "produced": 200},
    ])
    with pytest.raises(ValueError):
        evaluate_policy(verify_links(order_chain(parse_chain(backwards))))
    last_bad = link([
        {"id": "rec-a", "license": "MIT"},
        {"id": "rec-b", "parent": "rec-a", "license": "GPL-3.0"},
    ])
    with pytest.raises(ValueError):
        evaluate_policy(verify_links(order_chain(parse_chain(last_bad))))
    assert run_chain(document())["stages"] == list(STAGES)
