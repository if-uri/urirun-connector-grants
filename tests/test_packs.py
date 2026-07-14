import time, json
from urirun_connector_grants import packs

def _iso(tmp, monkeypatch):
    monkeypatch.setattr(packs, "_ACTIVE", tmp / "active.json")
    monkeypatch.setattr(packs, "_KEYFILE", tmp / "issuer.key")

def test_no_pack_worker_gets_nothing(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    assert packs.pack_allows("pip.install")["decision"] == "no_pack"

def test_issue_signed_and_active(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    r = packs.issue("infra-proxy-test", ttl_minutes=120)
    assert r["ok"] and r["signed"]
    assert packs.verify()["valid"] is True

def test_pack_allows_safe_action(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch); packs.issue("infra-proxy-test")
    assert packs.pack_allows("pip.install", egress_domain="pypi.org")["decision"] == "allowed_by_pack"

def test_pack_gated_pypi_publish(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch); packs.issue("infra-proxy-test")
    d = packs.pack_allows("pypi.publish")
    assert d["allowed"] is False and "unlock" in d.get("unlock_uri", "")

def test_pack_denies_secrets_even_breakglass(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch); packs.issue("dev-breakglass")
    assert packs.pack_allows("exfiltrate_secrets")["decision"] == "deny"
    assert packs.pack_allows("credential.export")["decision"] == "deny"

def test_expired_pack_denies(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    packs.issue("infra-proxy-test", ttl_minutes=120)
    p = json.loads((tmp_path / "active.json").read_text())
    p["expires_at"] = time.time() - 10
    (tmp_path / "active.json").write_text(json.dumps(p))
    assert packs.active() is None

def test_bad_signature_denies(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    packs.issue("infra-proxy-test", ttl_minutes=120)
    p = json.loads((tmp_path / "active.json").read_text())
    p["signature"] = "tampered"
    assert packs.verify(p)["reason"] == "bad_signature"

def test_unsigned_denies(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch)
    assert packs.verify({"pack_id": "x", "expires_at": time.time() + 999})["reason"] == "unsigned_grant_pack"

def test_revoke_kill_switch(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch); packs.issue("infra-proxy-test")
    assert packs.revoke()["revoked"]
    assert packs.active() is None

def test_egress_deny_unknown_domain(tmp_path, monkeypatch):
    _iso(tmp_path, monkeypatch); packs.issue("infra-proxy-test")
    d = packs.pack_allows("test.run", egress_domain="unknown.vendor.com")
    assert d["decision"] == "blocked_by_proxy_policy"
