import os, tempfile, json
from urirun_connector_grants import core

def test_bindings_three_schemes():
    b = core.urirun_bindings()["bindings"]
    assert any(k.startswith("policy://") for k in b)
    assert any(k.startswith("grant://") for k in b)
    assert any(k.startswith("unlock://") for k in b)

def test_policy_modes():
    assert core._YAML == core._DEFAULT_POLICY
    assert core.policy_check("connector.generate")["mode"] == "auto"
    assert core.policy_check("email.send")["mode"] == "approval"
    assert core.policy_check("node.restart")["mode"] == "gated"
    assert core.policy_check("exfiltrate_secrets")["mode"] == "never"

def test_decide_gated_creates_unlock(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "_GRANTS", tmp_path / "g.json")
    monkeypatch.setattr(core, "_UNLOCKS", tmp_path / "u.json")
    monkeypatch.setattr(core, "_unlock_ticket", lambda p, e: None)
    d = core.decide("node.restart", scope="lenovo")
    assert d["decision"] == "unlock"
    # po zatwierdzeniu grantu → execute
    gid = json.loads((tmp_path / "g.json").read_text())[0]["id"]
    core.grant_set_status(gid, "approved")
    d2 = core.decide("node.restart", scope="lenovo")
    assert d2["decision"] == "execute"

def test_auto_executes():
    assert core.decide("test.run")["decision"] == "execute"
    assert core.decide("exfiltrate_secrets")["decision"] == "deny"
