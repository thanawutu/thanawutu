#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""| r7engines [need=N] [refresh=true] [choices=true]

Scan engine load: every scan running in Rapid7 counts, whether this app started it or not
(Rapid7 schedules, scans started in the console, other tools). The poller refreshes the
load every minute while rescans run and every 5 minutes otherwise; refresh=true reads it
from Rapid7 now (needs the rescan capability).

choices=true returns the rows for the engine drop-down: "Least busy (auto)", "Site default",
then each engine least busy first; an engine is not selectable when it is offline, full, or
has fewer free slots than the `need` servers selected.
"""
from __future__ import absolute_import

import json
import sys

import r7_engines as E
import r7_lib as L
from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators


@Configuration(type="reporting")
class R7Engines(GeneratingCommand):
    need = Option(require=False, default=0, validate=validators.Integer(0, 100000))
    refresh = Option(require=False, default=False, validate=validators.Boolean())
    choices = Option(require=False, default=False, validate=validators.Boolean())

    @L.safe
    def generate(self):
        svc = L.command_service(self)
        settings = L.load_settings(svc)
        limit = int(settings.get("max_assets_per_engine") or 5)
        if self.refresh:
            cap = settings["rescan_capability"]
            if cap not in L.current_capabilities(svc):
                raise PermissionError("refresh=true needs the %s capability" % cap)
            engines = E.refresh(svc, L.make_client(svc, settings, role="scan"), L.kv(svc, L.SCAN_JOBS))
        else:
            engines = E.cached(svc)
        need = int(self.need or 0)
        rows = E.engine_options(engines, limit, need)
        if self.choices:
            best = next((r for r in rows if r["available"]), None)
            free_total = sum(r["free"] for r in rows if r["why"] == "" or r["why"].startswith("only"))
            if best:
                auto = "Least busy engine (auto: %s now, %d/%d)" % (best["name"], best["running"], limit)
            elif free_total and need:
                auto = "Least busy engines (auto: split, %d free slots now, the rest queued)" % free_total
            else:
                auto = "Least busy engine (auto: none free now, the job waits in the queue)"
            yield {"value": "auto", "label": auto, "order": 0}
            yield {"value": "site", "label": "Site default engine (as set in Rapid7)", "order": 1}
            for i, r in enumerate(rows):
                if not r["available"]:
                    continue  # Simple XML drop-downs cannot grey out a choice: unavailable engines are left out
                yield {"value": r["engine_id"], "order": 2 + i,
                       "label": "%s · %s%s" % (r["name"], "idle 0/%d" % limit if not r["running"]
                                              else "scanning %d/%d assets" % (r["running"], limit),
                                              " · least busy" if best and best["engine_id"] == r["engine_id"] else "")}
            return
        finished = self._finished_today(svc)
        for r in rows:
            e = engines.get(r["engine_id"]) or {}
            run = r["running"]
            status = ("Offline" if e.get("status") != "Active" else
                      "Full: scanning %d assets" % run if run >= limit else
                      "Scanning %d asset%s" % (run, "" if run == 1 else "s") if run else "Idle: no scan")
            yield {"engine": r["name"], "engine_id": r["engine_id"], "status": status,
                   "load": "—" if e.get("status") != "Active" else "%d / %d" % (run, limit),
                   "load_pct": 0 if e.get("status") != "Active" else min(100, int(round(run * 100.0 / limit))),
                   "running_now": e.get("scans_text") or "—", "finished_today": finished.get(r["engine_id"], 0),
                   "can_be_picked": "Yes" if r["available"] or (e.get("status") == "Active" and run < limit)
                   else "No (%s)" % ("offline" if e.get("status") != "Active" else "full"),
                   "address": e.get("address") or "", "refreshed": e.get("refreshed") or ""}
        if not rows:
            self.write_warning("No scan engine data yet: the poller reads it within 5 minutes once the scan "
                               "account is configured on the search head.")

    @staticmethod
    def _finished_today(svc):
        out = {}
        today = L.iso(L.utcnow())[:10]
        try:
            for j in L.kv(svc, L.SCAN_JOBS).query(query=json.dumps({"status": "Finished"}), sort="updated:-1", limit=500):
                if str(j.get("finished") or "")[:10] != today:
                    continue
                for g in j.get("groups") or []:
                    if g.get("engine_id"):
                        out[g["engine_id"]] = out.get(g["engine_id"], 0) + 1
        except Exception:
            pass
        return out


if __name__ == "__main__":
    dispatch(R7Engines, sys.argv, sys.stdin, sys.stdout, __name__)
