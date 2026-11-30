#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""| r7solution cve=CVE-... [hosts=asset_id,...] [limit=25]

Rapid7's fix for a CVE: the solutions of each Rapid7 check for the CVE and, with hosts=,
the best solution Rapid7 gives for each of those servers. Fixes are cached in the KV store
(r7_solutions). Anything not cached yet is queued and fetched by the poller (which holds
the Rapid7 credential) within about a minute: run the search again, or let the dashboard
panel refresh.
"""
from __future__ import absolute_import

import sys

import r7_lib as L
import r7_query as Q
from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators


@Configuration(type="reporting")
class R7Solution(GeneratingCommand):
    cve = Option(require=True)
    hosts = Option(require=False, default="")
    limit = Option(require=False, default=25, validate=validators.Integer(1, 200))

    @L.safe
    def generate(self):
        svc = L.command_service(self)
        settings = L.load_settings(svc)
        cve = (self.cve or "").strip().upper()
        info = Q.cve_info(svc, settings["index"], cve)
        vids = list(info["vuln_ids"]) + [v for v in Q.cve_finding_ids(svc, settings["index"], cve) if v not in info["vuln_ids"]]
        if not vids:
            self.write_warning("Rapid7 has no check for %s yet: no Rapid7 fix to show." % cve)
            return
        cache, reqs = L.kv(svc, "r7_solutions"), L.kv(svc, "r7_solution_requests")
        wanted = [(v, "") for v in vids[:10]]
        hosts = L.split_csv(self.hosts)[:int(self.limit)]
        if hosts:
            names = dict((r["asset_id"], r.get("hostname") or r.get("ip")) for r in Q.host_rows(svc, settings, hosts))
            # per server: the check(s) that server actually has
            for aid in names:
                for v in vids[:3]:
                    wanted.append((v, aid))
        else:
            names = {}
        queued = 0
        for vid, aid in wanted:
            key = ("%s__%s" % (vid, aid))[:500]
            doc = cache.query_by_id(key)
            if doc is None:
                if reqs.query_by_id(key) is None or (reqs.query_by_id(key) or {}).get("status") == "Failed":
                    reqs.batch_save({"_key": key, "vuln_id": vid, "asset_id": aid, "status": "Pending",
                                     "requested_by": L.command_user(self), "requested_at": L.iso(L.utcnow())})
                queued += 1
                yield {"scope": "Server " + names.get(aid, aid) if aid else "All servers", "rapid7_check": vid,
                       "type": "", "fix": "Fetching from Rapid7 (about a minute)...", "steps": "", "fetched": ""}
                continue
            sols = doc.get("solutions") or []
            if not sols:
                yield {"scope": "Server " + names.get(aid, aid) if aid else "All servers", "rapid7_check": vid,
                       "type": "", "fix": "Rapid7 lists no solution" if not aid else "Not affected or no solution for this server",
                       "steps": "", "fetched": doc.get("fetched")}
            for s in sols:
                yield {"scope": "Server " + names.get(aid, aid) if aid else "All servers", "rapid7_check": vid,
                       "type": s.get("type") or "", "fix": s.get("summary") or "", "steps": s.get("steps") or "",
                       "fetched": doc.get("fetched")}
        if queued:
            self.write_warning("%d fix lookup(s) queued; the poller fetches them from Rapid7 within about a minute." % queued)


if __name__ == "__main__":
    dispatch(R7Solution, sys.argv, sys.stdin, sys.stdout, __name__)
