# Author: Tom Sapletta · Part of the ifURI solution.
"""event:// — audyt wykonania. KAŻDA egzekucja zostawia ślad z pack_id (constraint require_trace).

To zamyka pętlę: policy/grant/proxy/delegation DECYDUJĄ, work PRZYDZIELA, event ZAPISUJE dowód
kto/co/pod jakim grant-packiem wykonał. Bez tego autonomia jest nieaudytowalna.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

_TRACE = Path(os.environ.get("URIRUN_EVENT_TRACE") or "~/.urirun/host-dashboard/event-trace.jsonl").expanduser()


def append(event: str, **fields: Any) -> dict[str, Any]:
    """Dopisz zdarzenie do trace; automatycznie dołącza pack_id aktywnego grant-packa."""
    from . import packs
    pack = packs.active()
    entry = {"ts": round(time.time(), 3), "event": event,
             "pack_id": pack.get("pack_id") if pack else None, **fields}
    try:
        _TRACE.parent.mkdir(parents=True, exist_ok=True)
        with _TRACE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return entry


def tail(n: int = 50, event: str = "", pack_id: str = "") -> list[dict]:
    if not _TRACE.is_file():
        return []
    out = []
    for ln in _TRACE.read_text(errors="replace").splitlines():
        try:
            e = json.loads(ln)
        except Exception:  # noqa: BLE001
            continue
        if event and e.get("event") != event:
            continue
        if pack_id and e.get("pack_id") != pack_id:
            continue
        out.append(e)
    return out[-int(n):]
