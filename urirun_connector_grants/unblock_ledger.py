# Author: Tom Sapletta · Part of the ifURI solution.
"""ODBLOKOWANIE RAZ = ZAPAMIĘTANE NA ZAWSZE. Człowiek odblokowuje ticket w /work JEDEN raz;
decyzja jest TRWAŁA i honorowana przez WSZYSTKIE bramki (claim-next gate, watchdog, reconciler).
System nigdy więcej nie prosi o odblokowanie tego samego ticketu — praca auto-kontynuuje.

Sedno (per Tom): dziś te same tickety re-blokują się i trzeba je odblokowywać wielokrotnie.
Ten ledger domyka to: unblock → zapis trwały (plik) → każda warstwa sprawdza go PRZED re-blokadą.

Klucz decyzyjny: ticket_id ORAZ stabilny typ (wait-gate, waiting, action, goal, source) —
odblokowanie IFURI-A typu waiting:node przepuszcza też IFURI-B z tym samym typem.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

_LEDGER = Path(os.environ.get("URIRUN_UNBLOCK_LEDGER")
               or "~/.urirun/host-dashboard/unblock-ledger.json").expanduser()

# wait-gate:* ↔ waiting:* — watchdog używa obu; aliasy łączą decyzje między gate a zwykłymi ticketami
_WAIT_KIND_TO_LABEL = {
    "waiting_node": ("wait-gate:waiting_node", "waiting:node"),
    "waiting_secret": ("wait-gate:waiting_secret", "waiting:secret"),
    "waiting_human": ("wait-gate:waiting_human", "waiting:human"),
    "waiting_external": ("wait-gate:waiting_external", "waiting:external"),
    "waiting_live_service": ("wait-gate:waiting_live_service", "waiting:live_service"),
    "waiting_policy": ("wait-gate:waiting_policy", "waiting:policy"),
    "waiting_frontier": ("wait-gate:waiting_frontier", "waiting:frontier"),
}


def _load() -> dict:
    try:
        return json.loads(_LEDGER.read_text()) if _LEDGER.is_file() else {}
    except Exception:  # noqa: BLE001
        return {}


def _save(data: dict) -> None:
    try:
        _LEDGER.parent.mkdir(parents=True, exist_ok=True)
        _LEDGER.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def _action_of_ticket(ticket: dict) -> str:
    """Kanoniczna akcja — lazy import gates gdy dostępny, inaczej heurystyka z labeli/nazwy."""
    try:
        from urirun_connector_work import gates
        return gates.action_of_ticket(ticket)
    except Exception:  # noqa: BLE001
        pass
    for lab in (ticket.get("labels") or []):
        s = str(lab).lower()
        if s.startswith("action:"):
            return s.split(":", 1)[1]
    m = re.search(r"\b([a-z_]+\.[a-z_]+)\b", ticket.get("name", ""))
    return m.group(1) if m and "." in m.group(1) else ""


def _wait_aliases(label: str) -> list[str]:
    """Rozszerz wait-gate:* / waiting:* o pary aliasów."""
    out: list[str] = []
    low = label.lower()
    if low.startswith("wait-gate:"):
        kind = low.split(":", 1)[1]
        pair = _WAIT_KIND_TO_LABEL.get(kind)
        if pair:
            out.extend(pair)
    elif low.startswith("waiting:"):
        suffix = low.split(":", 1)[1]
        for kind, pair in _WAIT_KIND_TO_LABEL.items():
            if pair[1] == low or suffix.replace("_", "") == kind.replace("waiting_", ""):
                out.extend(pair)
                break
        # waiting:node → wait-gate:waiting_node
        gate_kind = "waiting_" + suffix.replace("-", "_")
        if gate_kind in _WAIT_KIND_TO_LABEL:
            out.extend(_WAIT_KIND_TO_LABEL[gate_kind])
    return out


def decision_keys(ticket: dict) -> list[str]:
    """Stabilne klucze decyzyjne dla ticketu — używane do pamięci per typ, nie tylko per ID."""
    keys: list[str] = []
    tid = (ticket.get("id") or "").strip()
    if tid:
        keys.append(tid)

    labels = [str(x).lower() for x in (ticket.get("labels") or [])]
    for lab in labels:
        if lab.startswith(("wait-gate:", "waiting:", "goal:", "action:", "source:")):
            keys.append(lab)
            keys.extend(_wait_aliases(lab))

    action = _action_of_ticket(ticket)
    if action:
        keys.append(f"action:{action}")

    source = ticket.get("source")
    src_tool = (source.get("tool") if isinstance(source, dict) else str(source or "")).strip().lower()
    if src_tool:
        keys.append(f"source:{src_tool}")

    seen: set[str] = set()
    out: list[str] = []
    for k in keys:
        k = (k or "").strip()
        if k and k not in seen:
            seen.add(k)
            out.append(k)
    return out


def _entry(key: str, *, ticket_id: str = "", action: str = "", scope: str = "", by: str = "human",
           note: str = "", ts: float | None = None, key_type: str = "") -> dict[str, Any]:
    return {"key": key, "ticket": ticket_id, "key_type": key_type or ("ticket" if key == ticket_id else "type"),
            "action": action, "scope": scope, "by": by, "note": note,
            "unblocked_at": ts if ts is not None else time.time(), "status": "unblocked"}


def record_unblock(ticket_id: str, *, action: str = "", scope: str = "", by: str = "human",
                   note: str = "", ts: float | None = None, ticket: dict | None = None,
                   type_keys: list[str] | None = None) -> dict[str, Any]:
    """Zapisz TRWAŁE odblokowanie ticketu i jego typów. Idempotentne — powtórny zapis odświeża."""
    tid = (ticket_id or "").strip()
    if not tid:
        return {"ok": False, "error": "ticket_id wymagane"}
    data = _load()
    base = _entry(tid, ticket_id=tid, action=action, scope=scope, by=by, note=note, ts=ts, key_type="ticket")
    data[tid] = base
    remembered: list[str] = [tid]

    keys = list(type_keys or [])
    if ticket:
        keys.extend(decision_keys(ticket))
    if action:
        keys.append(f"action:{action}")
    seen = {tid}
    for key in keys:
        key = (key or "").strip()
        if not key or key in seen:
            continue
        seen.add(key)
        data[key] = {**base, "key": key, "key_type": "type" if key != tid else "ticket"}
        remembered.append(key)

    base["keys"] = remembered
    data[tid] = base
    _save(data)
    return {"ok": True, "ticket": tid, "remembered": True, "keys": remembered}


def is_unblocked(ticket_id: str) -> bool:
    """Czy ticket_id został kiedykolwiek odblokowany (bezpośredni wpis)."""
    rec = _load().get((ticket_id or "").strip())
    return bool(rec and rec.get("status") == "unblocked")


def is_unblocked_for(ticket: dict) -> bool:
    """Czy ticket jest odblokowany — po ID lub po dowolnym stabilnym kluczu typu."""
    data = _load()
    for key in decision_keys(ticket):
        rec = data.get(key)
        if rec and rec.get("status") == "unblocked":
            return True
    return False


def unblock_record(ticket_id: str) -> dict | None:
    return _load().get((ticket_id or "").strip())


def revoke_unblock(ticket_id: str) -> dict[str, Any]:
    """Cofnij odblokowanie ticketu i powiązanych kluczy typu zapisanych przy tym unblock."""
    data = _load()
    tid = (ticket_id or "").strip()
    if tid not in data:
        return {"ok": True, "revoked": None}
    rec = data[tid]
    keys_to_drop = {tid}
    if rec.get("keys"):
        keys_to_drop.update(rec["keys"])
    # usuń wpisy typu, które wskazują na ten ticket
    for k, v in list(data.items()):
        if v.get("ticket") == tid and v.get("status") == "unblocked":
            keys_to_drop.add(k)
    for k in keys_to_drop:
        data.pop(k, None)
    _save(data)
    return {"ok": True, "revoked": tid}


def list_unblocked() -> list[dict]:
    return sorted(_load().values(), key=lambda r: -(r.get("unblocked_at") or 0))


_TICKET_ID = re.compile(r"^[A-Z][A-Z0-9]*-\d+$", re.I)


def ledger_path() -> str:
    return str(_LEDGER)


def list_type_grants() -> list[dict]:
    """Trwałe granty per typ (waiting/action/wait-gate/…) — widok boardu /work."""
    out: list[dict] = []
    seen: set[str] = set()
    for rec in list_unblocked():
        key = (rec.get("key") or rec.get("ticket") or "").strip()
        if not key or key in seen or _TICKET_ID.match(key):
            continue
        if rec.get("key_type") == "ticket":
            continue
        seen.add(key)
        out.append(rec)
    return out


def list_ticket_grants() -> list[dict]:
    """Wpisy per ticket_id (w tym legacy bez key_type)."""
    out: list[dict] = []
    seen: set[str] = set()
    for rec in list_unblocked():
        key = (rec.get("key") or rec.get("ticket") or "").strip()
        if not key or key in seen or not _TICKET_ID.match(key):
            continue
        seen.add(key)
        out.append(rec)
    return out


def revoke_unblock_key(key: str) -> dict[str, Any]:
    """Cofnij pojedynczy klucz typu (bez kasowania całego ticketu)."""
    data = _load()
    k = (key or "").strip()
    if k not in data:
        return {"ok": True, "revoked": None}
    tid = data[k].get("ticket")
    data.pop(k)
    if tid and tid in data:
        keys = data[tid].get("keys") or []
        if k in keys:
            data[tid]["keys"] = [x for x in keys if x != k]
    _save(data)
    return {"ok": True, "revoked": k}