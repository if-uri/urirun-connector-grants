import time, json
from urirun_connector_grants import packs, events

def _iso(tmp, mp):
    mp.setattr(packs, "_ACTIVE", tmp / "active.json")
    mp.setattr(packs, "_KEYFILE", tmp / "issuer.key")
    mp.setattr(packs, "_SYNC", tmp / "sync.json")
    mp.setattr(events, "_TRACE", tmp / "trace.jsonl")

def test_sync_distributes_and_effective(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    packs.issue("infra-proxy-test")
    r = packs.sync()
    assert r["ok"] and (tmp_path / "sync.json").is_file()
    eff = packs.effective_grants("koru-worker-1")
    assert eff["in_audience"] is True and "pip.install" in eff["actions"]

def test_effective_out_of_audience(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    packs.issue("infra-proxy-test"); packs.sync()
    assert packs.effective_grants("random-agent-9")["in_audience"] is False

def test_event_trace_carries_pack_id(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    packs.issue("infra-proxy-test")
    e = events.append("ticket_claimed", ticket="IFURI-180")
    assert e["pack_id"].startswith("infra-proxy-test")
    assert events.tail(5, event="ticket_claimed")[-1]["ticket"] == "IFURI-180"

def test_trace_none_pack_after_revoke(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    packs.issue("infra-proxy-test"); packs.revoke()
    assert events.append("x")["pack_id"] is None
