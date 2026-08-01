# Author: Tom Sapletta · Part of the ifURI solution.
"""urirun-connector-grants — AUTONOMY CONTROL PLANE: policy:// + grant:// + unlock://.

Sedno (per Tom): LLM nie odblokuje systemu — proponuje. Runtime/policy DECYDUJE czy wolno.
Ta warstwa rozstrzyga „czy akcja jest dozwolona" JAWNIE (autonomy.yaml + granty), zamiast
zatrzymywać się lub prosić o prompt. Blokada → NIE „utknął", tylko `unlock://` request.

  * policy://host/action/query/check   — tryb akcji z autonomy.yaml (auto/gated/approval/never)
  * policy://host/action/query/decide  — PEŁNA decyzja: auto ⇒ wykonaj; gated ⇒ sprawdź grant;
                                          approval/gated-bez-grantu ⇒ utwórz unlock; never ⇒ deny
  * grant://host/grants/query/list · grant://host/grant/command/{request,approve,revoke}
  * grant://host/action/query/check    — czy jest aktywny grant dla akcji/agenta/scope
  * unlock://host/request/command/create — sformalizuj brakujące uprawnienie (ticket + event)

Read-only checki bezpieczne; mutacje grantów/unlock → isolated. Koperta nie rzuca.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import urirun

policy_conn = urirun.connector("policy", scheme="policy")
grant_conn = urirun.connector("grant", scheme="grant")
unlock_conn = urirun.connector("unlock", scheme="unlock")
event_conn = urirun.connector("event", scheme="event")

_DEFAULT_POLICY = Path(__file__).with_name("autonomy.yaml")
_YAML = Path(os.environ.get("URIRUN_AUTONOMY_YAML") or _DEFAULT_POLICY).expanduser()
_GRANTS = Path(os.environ.get("URIRUN_GRANTS_STORE") or "~/.urirun/host-dashboard/grants.json").expanduser()
_UNLOCKS = Path(os.environ.get("URIRUN_UNLOCKS_STORE") or "~/.urirun/host-dashboard/unlocks.json").expanduser()


def _policy() -> dict:
    try:
        import yaml
        return (yaml.safe_load(_YAML.read_text()) or {}).get("autonomy", {})
    except Exception:  # noqa: BLE001
        return {}


def policy_check(action: str) -> dict[str, Any]:
    """Tryb akcji wg autonomy.yaml: auto | gated | approval | never | unknown."""
    p = _policy()
    a = (action or "").strip()
    if a in (p.get("never_auto") or []):
        return {"action": a, "mode": "never", "allowed": False, "reason": "twarde bezpieczeństwo: nigdy automatycznie"}
    if a in (p.get("require_human_approval") or []):
        return {"action": a, "mode": "approval", "allowed": False, "reason": "nieodwracalne/wyjściowe → człowiek zatwierdza"}
    if a in (p.get("allow_with_runtime_gate") or []):
        return {"action": a, "mode": "gated", "allowed": False, "reason": "dozwolone PO sprawdzeniu grantu runtime"}
    if a in (p.get("allow_without_approval") or []):
        return {"action": a, "mode": "auto", "allowed": True, "reason": "odwracalne/lokalne → bez pytania"}
    return {"action": a, "mode": "unknown", "allowed": False,
            "reason": f"nieznana akcja → domyślnie gated ({p.get('default_level', 'L3_repair')})"}


def _load(store: Path) -> list:
    try:
        return json.loads(store.read_text()) if store.is_file() else []
    except Exception:  # noqa: BLE001
        return []


def _save(store: Path, data: list) -> None:
    try:
        store.parent.mkdir(parents=True, exist_ok=True)
        store.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def grant_check(action: str, agent: str = "", scope: str = "") -> dict[str, Any]:
    """Czy istnieje AKTYWNY, zatwierdzony grant dla akcji (+opcjonalnie agent/scope)."""
    for g in _load(_GRANTS):
        if g.get("status") != "approved" or g.get("action") != action:
            continue
        if agent and g.get("agent") not in ("", "*", agent):
            continue
        if scope and g.get("scope") not in ("", "*", scope):
            continue
        return {"granted": True, "grant": g}
    return {"granted": False}


def grant_request(action: str, agent: str = "*", scope: str = "*", duration: str = "24h", reason: str = "") -> dict:
    data = _load(_GRANTS)
    gid = f"grant-{action}-{agent}-{scope}".replace("/", "_")
    if any(g.get("id") == gid and g.get("status") in ("requested", "approved") for g in data):
        return {"ok": True, "id": gid, "already": True}
    data.append({"id": gid, "action": action, "agent": agent, "scope": scope,
                 "duration": duration, "reason": reason, "status": "requested"})
    _save(_GRANTS, data)
    return {"ok": True, "id": gid, "status": "requested"}


def grant_set_status(gid: str, status: str) -> dict:
    data = _load(_GRANTS)
    hit = next((g for g in data if g.get("id") == gid), None)
    if not hit:
        return {"ok": False, "error": f"grant {gid} nie istnieje"}
    hit["status"] = status
    _save(_GRANTS, data)
    return {"ok": True, "id": gid, "status": status}


def unlock_create(blocked_action: str, reason: str = "", risk: str = "medium",
                  suggested_grant: str = "", scope: str = "", project: str = "") -> dict:
    """Blokada → sformalizowana prośba (nie „utknął"). Idempotentnie + ticket approval + grant-request."""
    data = _load(_UNLOCKS)
    uid = f"unlock-{blocked_action}".replace("/", "_")[:80]
    if any(u.get("id") == uid and u.get("status") == "open" for u in data):
        return {"ok": True, "id": uid, "already": True}
    entry = {"id": uid, "blocked_action": blocked_action, "reason": reason or f"missing grant: {blocked_action}",
             "risk": risk, "suggested_grant": suggested_grant or f"allow {blocked_action}", "scope": scope,
             "status": "open"}
    data.append(entry)
    _save(_UNLOCKS, data)
    grant_request(blocked_action, scope=scope or "*", reason=f"unlock: {reason}")  # towarzyszący grant-request
    _unlock_ticket(project, entry)
    return {"ok": True, "id": uid, "created": entry}


def _unlock_ticket(project: str, entry: dict) -> None:
    import shutil
    import subprocess
    pf = shutil.which("planfile") or os.path.expanduser("~/github/if-uri/venv/bin/planfile")
    proj = project or os.path.expanduser("~/github/if-uri")
    try:
        subprocess.run([pf, "ticket", "create", f"[UNLOCK] {entry['blocked_action']}"[:80], "-p", "high",
                        "--source", "unlock", "-l", "unlock", "-l", "actor:human",
                        "-d", f"Zablokowane: {entry['blocked_action']}. {entry['reason']}. "
                        f"Sugerowany grant: {entry['suggested_grant']} (scope={entry['scope']}, risk={entry['risk']}). "
                        f"Zatwierdź: grant://host/grant/command/approve id={entry['id'].replace('unlock-', 'grant-')}"],
                       capture_output=True, timeout=15, cwd=proj)
    except Exception:  # noqa: BLE001
        pass


def decide(action: str, agent: str = "", scope: str = "", project: str = "") -> dict[str, Any]:
    """PEŁNA decyzja control-plane: auto ⇒ execute; gated+grant ⇒ execute; gated bez grantu / approval ⇒
    unlock; never ⇒ deny. To zamienia „LLM utknął" w jawną, śledzalną decyzję runtime."""
    pol = policy_check(action)
    mode = pol["mode"]
    if mode == "auto":
        return {"decision": "execute", "mode": mode, "reason": pol["reason"]}
    if mode == "never":
        return {"decision": "deny", "mode": mode, "reason": pol["reason"]}
    if mode == "gated":
        g = grant_check(action, agent, scope)
        if g["granted"]:
            return {"decision": "execute", "mode": mode, "reason": "grant istnieje", "grant": g["grant"]["id"]}
        u = unlock_create(action, pol["reason"], risk="medium", scope=scope, project=project)
        return {"decision": "unlock", "mode": mode, "reason": "brak grantu → unlock request", "unlock": u.get("id")}
    # approval / unknown → unlock (człowiek)
    u = unlock_create(action, pol["reason"], risk="high", scope=scope, project=project)
    return {"decision": "unlock", "mode": mode, "reason": pol["reason"], "unlock": u.get("id")}


# ---- handlery ----
@policy_conn.handler("action/query/check", isolated=False, meta={"label": "Tryb akcji wg autonomy.yaml (auto/gated/approval/never)"})
def policy_action_check(action: str = "") -> dict[str, Any]:
    return urirun.ok(connector="policy", action="policy-check", **policy_check(action))


@policy_conn.handler("action/query/decide", isolated=True, meta={"label": "Decyzja control-plane: execute/unlock/deny (policy+grant→unlock)"})
def policy_action_decide(action: str = "", agent: str = "", scope: str = "", project: str = "") -> dict[str, Any]:
    return urirun.ok(connector="policy", action="decide", **decide(action, agent, scope, project))


@grant_conn.handler("grants/query/list", isolated=False, meta={"label": "Lista grantów (uprawnień autonomii)"})
def grants_list() -> dict[str, Any]:
    return urirun.ok(connector="grant", action="list", grants=_load(_GRANTS))


@grant_conn.handler("action/query/check", isolated=False, meta={"label": "Czy jest aktywny grant dla akcji/agenta/scope"})
def grant_action_check(action: str = "", agent: str = "", scope: str = "") -> dict[str, Any]:
    return urirun.ok(connector="grant", action="grant-check", **grant_check(action, agent, scope))


@grant_conn.handler("grant/command/request", isolated=True, meta={"label": "Poproś o grant (uprawnienie)"})
def grant_command_request(action: str = "", agent: str = "*", scope: str = "*", duration: str = "24h", reason: str = "") -> dict[str, Any]:
    return urirun.ok(connector="grant", **grant_request(action, agent, scope, duration, reason))


@grant_conn.handler("grant/command/approve", isolated=True, meta={"label": "Zatwierdź grant (człowiek) — od teraz bez pytania w zakresie"})
def grant_command_approve(id: str = "") -> dict[str, Any]:
    return urirun.ok(connector="grant", **grant_set_status(id, "approved"))


@grant_conn.handler("grant/command/revoke", isolated=True, meta={"label": "Cofnij grant"})
def grant_command_revoke(id: str = "") -> dict[str, Any]:
    return urirun.ok(connector="grant", **grant_set_status(id, "revoked"))


@grant_conn.handler("pack/command/issue", isolated=True, meta={"label": "Wystaw PODPISANY grant-pack z profilu (ekosystemowy, TTL)"})
def grant_pack_issue(profile: str = "", ttl_minutes: int = 0, targets: list | None = None) -> dict[str, Any]:
    from . import packs
    return urirun.ok(connector="grant", **packs.issue(profile, ttl_minutes, targets))


@grant_conn.handler("pack/query/active", isolated=False, meta={"label": "Aktywny grant-pack (co ekosystem może teraz)"})
def grant_pack_active() -> dict[str, Any]:
    from . import packs
    p = packs.active()
    if not p:
        return urirun.ok(connector="grant", action="pack-active", active=None)
    return urirun.ok(connector="grant", action="pack-active", pack_id=p["pack_id"], profile=p["profile"],
                     audience=p.get("audience"), verify=packs.verify(p),
                     egress=p["profile_data"].get("egress"), deny=p["profile_data"].get("deny"))


@grant_conn.handler("pack/query/verify", isolated=False, meta={"label": "Weryfikuj podpis+expiry+audience packa (unsigned→deny)"})
def grant_pack_verify() -> dict[str, Any]:
    from . import packs
    return urirun.ok(connector="grant", action="pack-verify", **packs.verify())


@grant_conn.handler("pack/command/revoke", isolated=True, meta={"label": "Kill-switch: cofnij grant-pack (cały ekosystem traci uprawnienia)"})
def grant_pack_revoke(pack_id: str = "") -> dict[str, Any]:
    from . import packs
    return urirun.ok(connector="grant", action="pack-revoke", **packs.revoke(pack_id))


@grant_conn.handler("pack/query/allows", isolated=False, meta={"label": "Czy aktywny pack pozwala akcję dla agenta/egress (rdzeń egzekucji)"})
def grant_pack_allows(action: str = "", agent: str = "", egress_domain: str = "") -> dict[str, Any]:
    from . import packs
    return urirun.ok(connector="grant", action="pack-allows", **packs.pack_allows(action, agent, egress_domain))


@grant_conn.handler("pack/command/sync", isolated=True, meta={"label": "Dystrybuuj pack do hosta/workerów/docker/node (współdzielona ścieżka ro)"})
def grant_pack_sync(targets: list | None = None) -> dict[str, Any]:
    from . import events, packs
    r = packs.sync(targets)
    if r.get("ok"):
        events.append("grant_pack_synced", targets=r.get("targets"))
    return urirun.ok(connector="grant", action="pack-sync", **r)


@grant_conn.handler("node/grants/query/effective", isolated=False, meta={"label": "Efektywne granty node/workera (z zsync. packa)"})
def grant_node_effective(target: str = "") -> dict[str, Any]:
    from . import packs
    return urirun.ok(connector="grant", action="effective", **packs.effective_grants(target))


@event_conn.handler("host/trace/command/append", isolated=True, meta={"label": "Dopisz zdarzenie do audytu (auto pack_id) — require_trace"})
def event_trace_append(event: str = "", fields: dict | None = None) -> dict[str, Any]:
    from . import events
    return urirun.ok(connector="event", action="trace-append", **events.append(event or "event", **(fields or {})))


@event_conn.handler("host/trace/query/tail", isolated=False, meta={"label": "Ostatnie zdarzenia audytu (filtr event/pack_id)"})
def event_trace_tail(n: int = 50, event: str = "", pack_id: str = "") -> dict[str, Any]:
    from . import events
    return urirun.ok(connector="event", action="trace-tail", events=events.tail(n, event, pack_id))


@grant_conn.handler("unblock/command/record", isolated=True,
              meta={"label": "ODBLOKUJ RAZ = ZAPAMIĘTAJ: trwałe odblokowanie ticketu (bramki nie re-pytają)"})
def grant_unblock_record(ticket_id: str = "", action: str = "", scope: str = "", note: str = "") -> dict[str, Any]:
    from . import unblock_ledger
    return urirun.ok(connector="grant", **unblock_ledger.record_unblock(ticket_id, action=action, scope=scope, note=note))


@grant_conn.handler("unblock/query/check", isolated=False, meta={"label": "Czy ticket trwale odblokowany przez człowieka"})
def grant_unblock_check(ticket_id: str = "") -> dict[str, Any]:
    from . import unblock_ledger
    return urirun.ok(connector="grant", action="unblock-check", ticket=ticket_id,
                     unblocked=unblock_ledger.is_unblocked(ticket_id), record=unblock_ledger.unblock_record(ticket_id))


@grant_conn.handler("unblock/query/list", isolated=False, meta={"label": "Wszystkie trwale odblokowane tickety"})
def grant_unblock_list() -> dict[str, Any]:
    from . import unblock_ledger
    return urirun.ok(connector="grant", action="unblock-list", unblocked=unblock_ledger.list_unblocked())


@unlock_conn.handler("request/command/create", isolated=True, meta={"label": "Blokada → sformalizowana prośba o uprawnienie (ticket+grant-request)"})
def unlock_request_create(blocked_action: str = "", reason: str = "", risk: str = "medium",
                          suggested_grant: str = "", scope: str = "", project: str = "") -> dict[str, Any]:
    if not blocked_action:
        return urirun.fail("blocked_action wymagane", connector="unlock", action="unlock")
    return urirun.ok(connector="unlock", **unlock_create(blocked_action, reason, risk, suggested_grant, scope, project))


def urirun_bindings() -> dict[str, Any]:
    b: dict[str, Any] = {}
    for c in (policy_conn, grant_conn, unlock_conn, event_conn):
        b.update(c.bindings().get("bindings", {}))
    return {"bindings": b}
