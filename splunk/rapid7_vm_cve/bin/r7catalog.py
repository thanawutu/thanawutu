#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""| r7catalog [mode=auto|full|sync|status] [pages=N] [reset=true]

Keeps the full Rapid7 check catalog (every vulnerability check: title, severity, CVSS,
published / added / modified dates, CVEs) in the KV store collection r7_vuln_catalog,
straight from the search head: nothing is indexed, so it uses no license, and no entry
is ever dropped by index retention.

mode=auto (scheduled every 15 minutes):
  - while the full load is not finished, read the next `catalog_pages_per_run` pages
    (500 checks each, sorted by check ID so pages stay stable) and save them;
  - once finished, every `catalog_sync_hours` read the checks modified since the last
    sync (newest first, with `catalog_overlap_days` of overlap) and merge them by check ID.
mode=full reset=true restarts the full load; mode=status only reports.
"""
from __future__ import absolute_import

import datetime
import sys

import r7_lib as L
from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators

CATALOG = "r7_vuln_catalog"
STATE = "r7_catalog_state"
STATE_KEY = "state"
BATCH = 500


@Configuration(type="reporting")
class R7Catalog(GeneratingCommand):
    mode = Option(require=False, default="auto")
    pages = Option(require=False, validate=validators.Integer(1, 5000))
    reset = Option(require=False, default=False, validate=validators.Boolean())

    @L.safe
    def generate(self):
        svc = L.command_service(self)
        settings = L.load_settings(svc)
        state_kv = L.kv(svc, STATE)
        st = state_kv.query_by_id(STATE_KEY) or {"_key": STATE_KEY, "mode": "full", "next_page": 0}
        mode = (self.mode or "auto").lower()
        if self.reset:
            st = {"_key": STATE_KEY, "mode": "full", "next_page": 0}
        if mode == "status":
            yield self._row(st, "status", 0, 0)
            return
        if not L.on_search_head(svc):
            yield self._row(st, "skipped: not a search head (forwarder)", 0, 0)
            return
        client = L.make_client(svc, settings, role="scan")
        size = int(settings.get("page_size") or 500)
        now = L.utcnow()
        if mode == "full" or (mode == "auto" and st.get("mode") != "done"):
            yield self._full(svc, client, settings, state_kv, st, size, now)
            return
        if mode == "sync" or mode == "auto":
            last = L.parse_date(st.get("last_sync"))
            hours = float(settings.get("catalog_sync_hours") or 24)
            if mode == "auto" and last and now - last < datetime.timedelta(hours=hours):
                yield self._row(st, "up to date (next sync after %s)" % L.iso(last + datetime.timedelta(hours=hours)), 0, 0)
                return
            yield self._sync(svc, client, settings, state_kv, st, size, now, last)
            return
        raise ValueError("mode= must be auto, full, sync or status")

    def _save(self, svc, docs):
        kv = L.kv(svc, CATALOG)
        for i in range(0, len(docs), BATCH):
            kv.batch_save(*docs[i:i + BATCH])

    def _full(self, svc, client, settings, state_kv, st, size, now):
        per_run = int(self.pages or settings.get("catalog_pages_per_run") or 100)
        page = int(st.get("next_page") or 0)
        if page == 0:
            st["full_started"] = L.iso(now)
        saved, total_pages, total = 0, st.get("total_pages"), st.get("total")
        for _ in range(per_run):
            res, tp, tr = client.page("/api/3/vulnerabilities", page, size, {"sort": "id,ASC"})
            total_pages, total = tp if tp is not None else total_pages, tr if tr is not None else total
            docs = [L.vuln_catalog_doc(v) for v in res if v.get("id")]
            if docs:
                self._save(svc, docs)
                saved += len(docs)
            page += 1
            st.update({"next_page": page, "total_pages": total_pages, "total": total,
                       "loaded": int(st.get("loaded") or 0) + len(docs), "last_run": L.iso(L.utcnow())})
            state_kv.batch_save(L.clean_doc(st))  # resumable after every page
            if total_pages is None or page >= int(total_pages) or not res:
                st.update({"mode": "done", "full_done": L.iso(L.utcnow()),
                           # changes made while the full load ran are picked up by the first sync
                           "last_sync": st.get("full_started") or L.iso(now)})
                state_kv.batch_save(L.clean_doc(st))
                break
        return self._row(st, "full load" + (" finished" if st.get("mode") == "done" else " in progress"),
                         saved, client.calls)

    def _sync(self, svc, client, settings, state_kv, st, size, now, last):
        overlap = datetime.timedelta(days=int(settings.get("catalog_overlap_days") or 2))
        cutoff = (last - overlap) if last else (now - datetime.timedelta(days=30))
        saved, page, done = 0, 0, False
        while not done:
            res, tp, _ = client.page("/api/3/vulnerabilities", page, size, {"sort": "modified,DESC"})
            docs = []
            for v in res:
                mod = L.parse_date(v.get("modified"))
                if mod and mod < cutoff:
                    done = True
                    break
                if v.get("id"):
                    docs.append(L.vuln_catalog_doc(v))
            if docs:
                self._save(svc, docs)
                saved += len(docs)
            page += 1
            if not res or tp is None or page >= int(tp) or page >= int(settings.get("vuln_content_max_pages") or 400):
                done = True
        st.update({"last_sync": L.iso(now), "last_run": L.iso(L.utcnow()),
                   "last_sync_saved": saved})
        state_kv.batch_save(L.clean_doc(st))
        return self._row(st, "sync", saved, client.calls)

    @staticmethod
    def _row(st, what, saved, calls):
        total = st.get("total")
        loaded = int(st.get("loaded") or 0)
        return {"result": what, "checks_saved_now": saved, "api_calls": calls,
                "full_load": "finished %s" % st.get("full_done") if st.get("mode") == "done"
                else "page %s of %s" % (st.get("next_page") or 0, st.get("total_pages") or "?"),
                "checks_in_rapid7": total if total is not None else "", "checks_loaded": loaded,
                "last_sync": st.get("last_sync") or "", "last_run": st.get("last_run") or ""}


if __name__ == "__main__":
    dispatch(R7Catalog, sys.argv, sys.stdin, sys.stdout, __name__)
