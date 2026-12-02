#!/usr/bin/env python3
"""Regression test for health result delivery while functional probes are still running."""

from threading import Event
from unittest.mock import patch

import cmdb_worker


def check(name, **spec):
    return {"id": name, "hash": "test", "spec": {"entity": name, "kind": "http", **spec}}


def test_streams_fast_results():
    fast_recorded = Event()
    posted = []
    container = check("container", kind="container")
    slow_checks = [check(f"inference-{i}", method="POST") for i in range(16)]

    def probe(spec, **kwargs):
        name = spec["entity"]
        if name.startswith("inference"):
            assert fast_recorded.wait(5), "Functional probes blocked publication of a ready fast result"
        return {"status": "up", "detail": "ready"}

    def action(payload):
        batch = [row["id"] for row in payload["results"]]
        assert 1 <= len(batch) <= 50
        posted.extend(batch)
        if "readiness" in batch:
            fast_recorded.set()
        return {"recorded": len(batch), "stale": 0,
                "container_followups": [container] if "readiness" in batch else []}

    with (
        patch.object(cmdb_worker.health_engine, "run", side_effect=probe),
        patch.object(cmdb_worker.health_engine, "validate", return_value=[]),
        patch.object(cmdb_worker, "sablier_map", return_value={}),
        patch.object(cmdb_worker, "load_secrets", return_value={}),
    ):
        cmdb_worker.health(action, {"checks": slow_checks + [check("readiness")]})

    assert posted[0] == "readiness"
    assert sorted(posted) == sorted(["readiness", "container", *(c["id"] for c in slow_checks)])


def test_invalid_spec_not_run():
    """A check edited in the app (health_edit) is validated by the worker: an outside host is never probed."""
    posted = []
    bad = {"id": "server:x#ssh", "hash": "test", "spec": {"entity": "server:x", "name": "ssh", "kind": "tcp",
                                                          "host": "203.0.113.77", "port": 22, "note": "n"}}
    with (
        patch.object(cmdb_worker.health_engine, "run", side_effect=AssertionError("ran an invalid check")),
        patch.object(cmdb_worker, "sablier_map", return_value={}),
        patch.object(cmdb_worker, "load_secrets", return_value={}),
    ):
        cmdb_worker.health(lambda p: posted.extend(p["results"]) or {"recorded": len(p["results"]), "stale": 0}, {"checks": [bad]})
    assert posted and posted[0]["status"] == "error" and posted[0]["detail"].startswith("invalid check: host"), posted


if __name__ == "__main__":
    test_streams_fast_results()
    test_invalid_spec_not_run()
    print("Worker streaming regression test passed")
