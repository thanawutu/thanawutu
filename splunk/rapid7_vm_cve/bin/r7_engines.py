# -*- coding: utf-8 -*-
"""Scan engine load (1.2.0).

refresh(): reads the Rapid7 scan engines and the scans running now, counts the assets each
engine is scanning (for this app's rescans: the servers sent; for other scans: what Rapid7
reports) and stores one KV document per engine in r7_engines.

assign(): splits a rescan's site groups over engines so that no engine scans more than
`max_assets_per_engine` assets at once. Servers that do not fit stay queued and are started
by a later poller run, when an engine has free slots.
  engine = "site" : each site's own engine in Rapid7 (no limit check: Rapid7 picks it)
  engine = "auto" : least busy engines first
  engine = <id>   : that engine only
"""
from __future__ import absolute_import

import json

import r7_lib as L

ENGINES = "r7_engines"
ACTIVE_ENGINE_STATES = ("active", "")


def _is_active(e):
    return str(e.get("status") or "").lower() in ACTIVE_ENGINE_STATES


def refresh(svc, client, jobs_kv=None):
    """Return {engine_id: doc} and store it in the KV store."""
    engines = client.scan_engines()
    scans = client.active_scans()
    app_scan_hosts, app_scan_engine = {}, {}
    if jobs_kv is not None:
        for j in jobs_kv.query(query=json.dumps({"status": {"$in": ["Requested", "Running", "Collecting"]}})):
            for g in j.get("groups") or []:
                if g.get("scan_id") and str(g.get("scan_status") or "") not in L.TERMINAL_SCAN_STATES:
                    app_scan_hosts[str(g["scan_id"])] = (len(g.get("hosts") or []), j.get("job_id"), g.get("site_name"))
                    if g.get("engine_id"):
                        app_scan_engine[str(g["scan_id"])] = str(g["engine_id"])
    load, texts = {}, {}
    for s in scans:
        eid = str(s.get("engineId") or "")
        if not eid:
            continue
        sid = str(s.get("id") or "")
        if sid in app_scan_hosts:
            n, job_id, site = app_scan_hosts[sid]
            label = "%s · %s · %d asset%s" % (job_id, site, n, "" if n == 1 else "s")
        else:
            n = max(1, int(s.get("assets") or 0))
            label = "Rapid7 scan %s%s · %d asset%s" % (sid, (" · " + s["scanName"]) if s.get("scanName") else "",
                                                     n, "" if n == 1 else "s")
        load[eid] = load.get(eid, 0) + n
        texts.setdefault(eid, []).append(label + " · " + str(s.get("status") or "running").lower())
    listed = set(str(s.get("id") or "") for s in scans)
    for sid, eid in app_scan_engine.items():
        if sid not in listed:  # just started by this app, not listed by Rapid7 yet
            n, job_id, site = app_scan_hosts[sid]
            load[eid] = load.get(eid, 0) + n
            texts.setdefault(eid, []).append("%s · %s · %d asset%s · starting" % (job_id, site, n, "" if n == 1 else "s"))
    now = L.iso(L.utcnow())
    out = {}
    for e in engines:
        eid = str(e.get("id") or "")
        if not eid:
            continue
        out[eid] = {"_key": eid, "engine_id": eid, "name": e.get("name") or eid, "address": e.get("address") or "",
                    "status": "Active" if _is_active(e) else ("Offline" if e.get("status") else "Active"),
                    "rapid7_status": e.get("status") or "",
                    "running_assets": load.get(eid, 0), "running_scans": len(texts.get(eid, [])),
                    "scans_text": "; ".join(texts.get(eid, [])) or "", "refreshed": now}
    if out:
        kv = L.kv(svc, ENGINES)
        try:
            for old in kv.query(fields="_key"):
                if old.get("_key") not in out:
                    kv.delete_by_id(old["_key"])
        except Exception:
            pass
        kv.batch_save(*out.values())
    return out


def save(svc, engines):
    try:
        if engines:
            L.kv(svc, ENGINES).batch_save(*[dict(e, _key=k) for k, e in engines.items()])
    except Exception:
        pass


def cached(svc):
    try:
        return dict((d.get("engine_id"), d) for d in L.kv(svc, ENGINES).query())
    except Exception:
        return {}


def assign(groups, choice, engines, limit):
    """groups: job groups (dicts with hosts; launched ones have scan_id).
    Returns (to_start, waiting): to_start = [(group, hosts, engine_id)], waiting = hosts left per group id."""
    choice = str(choice or "site")
    pending = [g for g in groups if not g.get("scan_id") and g.get("hosts")]
    if choice == "site" or not engines:  # no engine list (cannot read engines): let Rapid7 use the site engine
        return [(g, list(g["hosts"]), "") for g in pending], {}
    free = {}
    for eid, e in engines.items():
        if e.get("status") == "Active":
            free[eid] = max(0, int(limit) - int(e.get("running_assets") or 0))
    if choice != "auto":
        free = {choice: free.get(choice, 0)} if choice in free else {}
    to_start, waiting = [], {}
    for g in pending:
        hosts = list(g["hosts"])
        while hosts:
            cands = [eid for eid, n in free.items() if n > 0]
            if not cands:
                break
            # least busy first: most free slots
            eid = sorted(cands, key=lambda k: (-free[k], k))[0]
            take = hosts[:free[eid]]
            hosts = hosts[len(take):]
            free[eid] -= len(take)
            to_start.append((g, take, eid))
        if hosts:
            waiting[id(g)] = hosts
    return to_start, waiting


def engine_options(engines, limit, need=0):
    """Rows for the dashboard drop-down: least busy first, unavailable ones flagged."""
    rows = []
    for eid, e in engines.items():
        run = int(e.get("running_assets") or 0)
        active = e.get("status") == "Active"
        why = "" if active and run < limit and run + need <= limit else (
            "offline" if not active else ("full" if run >= limit else "only %d free" % (limit - run)))
        rows.append({"engine_id": eid, "name": e.get("name"), "running": run, "free": max(0, limit - run),
                     "available": not why, "why": why})
    return sorted(rows, key=lambda r: (r["why"] == "offline", not r["available"], r["running"], r["name"] or ""))
