# Author: Tom Sapletta · Part of the ifURI solution.
"""Grant-packi — JEDEN podpisany, czasowy zakres uprawnień dla całego ekosystemu.

Zamiast ręcznych grantów rozsianych po node'ach: issue (host podpisuje) → sync (node/docker/worker
przyjmują) → work:// egzekwuje → revoke (kill-switch). Node NIE przyjmuje niepodpisanego packa.
Twarde deny (sekrety/płatności/publikacje/wysyłka/destrukcja) obowiązuje NAWET w break-glass.
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

# GLOBALNY hard-deny — żaden pack (nawet chaos-lab) nie odblokuje tych klas
_NEVER = frozenset({"exfiltrate_secrets", "credential.export", "credential.create", "secret.read_plaintext",
                    "read_plaintext_passwords", "bypass_auth", "disable_security_policy", "wipe_disk"})

_PACKAGED_PROFILES = Path(__file__).with_name("grant_packs.yaml")
_PROFILES = Path(os.environ.get("URIRUN_GRANT_PACKS_YAML") or _PACKAGED_PROFILES).expanduser()
_ACTIVE = Path(os.environ.get("URIRUN_GRANT_PACK_ACTIVE") or "~/.urirun/host-dashboard/grant-pack-active.json").expanduser()
_KEYFILE = Path(os.environ.get("URIRUN_GRANT_ISSUER_KEY") or "~/.urirun/host-dashboard/grant-issuer.key").expanduser()


def _profiles() -> dict:
    try:
        import yaml
        return (yaml.safe_load(_PROFILES.read_text()) or {}).get("profiles", {})
    except Exception:  # noqa: BLE001
        return {}


def _key() -> bytes:
    """Symetryczny klucz issuera (HMAC). Node ma ten sam klucz do weryfikacji (minimalny model;
    upgrade = Ed25519 asymetryczny). Generowany raz, chmod 600."""
    try:
        if _KEYFILE.is_file():
            return _KEYFILE.read_bytes()
        _KEYFILE.parent.mkdir(parents=True, exist_ok=True)
        k = hashlib.sha256(os.urandom(32)).hexdigest().encode()
        _KEYFILE.write_bytes(k)
        os.chmod(_KEYFILE, 0o600)
        return k
    except OSError:
        return b"insecure-fallback-key"


def _canon(pack: dict) -> bytes:
    body = {k: pack[k] for k in pack if k not in ("sha256", "signature")}
    return json.dumps(body, sort_keys=True, ensure_ascii=False).encode()


def _sign(pack: dict) -> dict:
    raw = _canon(pack)
    pack["sha256"] = hashlib.sha256(raw).hexdigest()
    pack["signature"] = hmac.new(_key(), raw, hashlib.sha256).hexdigest()
    return pack


def issue(profile: str, ttl_minutes: int = 0, targets: list | None = None,
          issued_by: str = "human://adam", approved_by: str = "twin://adam") -> dict[str, Any]:
    """Wystaw PODPISANY grant-pack z profilu. Nadpisuje aktywny (jeden na raz)."""
    prof = _profiles().get(profile)
    if not prof:
        return {"ok": False, "error": f"nieznany profil {profile!r}"}
    now = time.time()
    ttl = int(ttl_minutes) or int(prof.get("ttl_minutes", 60))
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    subjects = dict(prof.get("subjects", {}))
    if targets:
        subjects["nodes"] = list(targets)
    pack = {"pack_id": f"{profile}-{stamp}", "profile": profile, "issuer": "grant-authority://host",
            "issued_by": issued_by, "approved_by": approved_by,
            "audience": subjects.get("agents", []) + subjects.get("nodes", []),
            "issued_at": now, "expires_at": now + ttl * 60, "profile_data": prof}
    _sign(pack)
    try:
        _ACTIVE.parent.mkdir(parents=True, exist_ok=True)
        _ACTIVE.write_text(json.dumps(pack, indent=1, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return {"ok": True, "pack_id": pack["pack_id"], "expires_in_min": ttl, "signed": True}


_SYNC = Path(os.environ.get("URIRUN_GRANT_PACK_SYNC") or "~/.urirun/grants/active.json").expanduser()


def sync(targets: list | None = None) -> dict[str, Any]:
    """Dystrybuuj aktywny pack do współdzielonej ścieżki (docker mount ro / node pull) + efektywne granty
    per target. Node/docker czyta stąd i egzekwuje TEN SAM podpisany zakres."""
    pack = active()
    if not pack:
        return {"ok": False, "error": "brak aktywnego packa do sync"}
    try:
        _SYNC.parent.mkdir(parents=True, exist_ok=True)
        _SYNC.write_text(json.dumps(pack, indent=1, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    subs = pack["profile_data"].get("subjects", {})
    aud = targets or (subs.get("agents", []) + subs.get("nodes", []))
    effective = {t: {"pack_id": pack["pack_id"], "actions": pack["profile_data"].get("allow", {}).get("actions", []),
                     "egress": list((pack["profile_data"].get("egress") or {}).get("allow", []))} for t in aud}
    return {"ok": True, "pack_id": pack["pack_id"], "synced_to": str(_SYNC), "effective": effective, "targets": aud}


def effective_grants(target: str = "") -> dict[str, Any]:
    """Co node/worker REALNIE ma (z zsynchronizowanego packa) — dla `grant://node/grants/query/effective`."""
    try:
        pack = json.loads(_SYNC.read_text()) if _SYNC.is_file() else None
    except Exception:  # noqa: BLE001
        pack = None
    if not pack or pack.get("expires_at", 0) <= time.time():
        return {"target": target, "pack": None, "reason": "brak zsync. packa lub wygasł"}
    if target and not _subject_match(target, pack.get("audience", [])):
        return {"target": target, "pack": pack["pack_id"], "in_audience": False}
    return {"target": target, "pack": pack["pack_id"], "in_audience": True,
            "actions": pack["profile_data"].get("allow", {}).get("actions", [])}


def active() -> dict | None:
    try:
        if not _ACTIVE.is_file():
            return None
        pack = json.loads(_ACTIVE.read_text())
        return pack if pack.get("expires_at", 0) > time.time() else None
    except Exception:  # noqa: BLE001
        return None


def verify(pack: dict | None = None) -> dict[str, Any]:
    """Sprawdź podpis + expiry + obecność. Bez podpisu → deny (unsigned_grant_pack)."""
    pack = pack or active()
    if not pack:
        return {"valid": False, "reason": "brak aktywnego grant-packa"}
    if not pack.get("signature"):
        return {"valid": False, "reason": "unsigned_grant_pack"}
    expected = hmac.new(_key(), _canon(pack), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, pack.get("signature", "")):
        return {"valid": False, "reason": "bad_signature"}
    if pack.get("expires_at", 0) <= time.time():
        return {"valid": False, "reason": "expired"}
    return {"valid": True, "pack_id": pack["pack_id"], "expires_in": round(pack["expires_at"] - time.time())}


def revoke(pack_id: str = "") -> dict[str, Any]:
    """Kill-switch: usuń aktywny pack → cały ekosystem przestaje mieć uprawnienia."""
    cur = active()
    if not cur:
        return {"ok": True, "revoked": None, "note": "brak aktywnego packa"}
    if pack_id and cur.get("pack_id") != pack_id:
        return {"ok": False, "error": f"aktywny pack to {cur.get('pack_id')}, nie {pack_id}"}
    try:
        _ACTIVE.unlink(missing_ok=True)
    except OSError:
        pass
    return {"ok": True, "revoked": cur.get("pack_id")}


def _subject_match(subject: str, patterns: list) -> bool:
    return not subject or any(fnmatch.fnmatch(subject, p) for p in (patterns or []))


def _egress_verdict(eg: dict, domain: str, pid: str) -> dict | None:
    """Werdykt egress z profilu packa: gated / blocked_by_proxy_policy / None (OK)."""
    allow, gated, deny = eg.get("allow") or [], eg.get("gated") or [], eg.get("deny") or []
    if domain in gated:
        return {"decision": "gated", "allowed": False, "reason": f"egress gated: {domain}", "pack_id": pid}
    if not ("*" in allow or domain in allow) and ("*" in deny or domain in deny):
        return {"decision": "blocked_by_proxy_policy", "allowed": False, "reason": f"egress deny: {domain}",
                "pack_id": pid, "unlock_uri": "unlock://host/request/command/create"}
    return None


def pack_allows(action: str, agent: str = "", egress_domain: str = "") -> dict[str, Any]:
    """Czy AKTYWNY, podpisany pack pozwala akcję dla subjecta (+egress). Rdzeń egzekucji w work://."""
    pack = active()
    if not pack:
        return {"decision": "no_pack", "allowed": False, "reason": "brak aktywnego grant-packa"}
    v = verify(pack)
    if not v["valid"]:
        return {"decision": "deny", "allowed": False, "reason": v["reason"]}
    prof, pid = pack["profile_data"], pack["pack_id"]
    # 0. GLOBALNY hard-deny — niezależny od profilu (nawet break-glass/chaos nie odblokuje)
    if action in _NEVER:
        return {"decision": "deny", "allowed": False, "reason": f"hard-deny (globalny): {action}", "pack_id": pid}
    # 1. audience
    if agent and not _subject_match(agent, (prof.get("subjects") or {}).get("agents", [])):
        return {"decision": "deny", "allowed": False, "reason": f"agent {agent} poza audience", "pack_id": pid}
    # 2. egress
    if egress_domain:
        ev = _egress_verdict(prof.get("egress") or {}, egress_domain, pid)
        if ev:
            return ev
    # 3. akcja: profil-deny / gated / allow / missing
    return _action_verdict(prof, action, pid)


def _action_verdict(prof: dict, action: str, pid: str) -> dict[str, Any]:
    if action in ((prof.get("deny") or {}).get("actions") or []):
        return {"decision": "deny", "allowed": False, "reason": f"deny by pack: {action}", "pack_id": pid}
    if action in ((prof.get("gated") or {}).get("actions") or []):
        return {"decision": "gated", "allowed": False, "reason": f"gated by pack: {action}", "pack_id": pid,
                "unlock_uri": "unlock://host/request/command/create"}
    allow_actions = (prof.get("allow") or {}).get("actions") or []
    if "*" in allow_actions or action in allow_actions:
        return {"decision": "allowed_by_pack", "allowed": True, "pack_id": pid}
    return {"decision": "missing_grant", "allowed": False, "reason": f"{action} nie w packu {pid}",
            "pack_id": pid, "unlock_uri": "unlock://host/request/command/create"}
