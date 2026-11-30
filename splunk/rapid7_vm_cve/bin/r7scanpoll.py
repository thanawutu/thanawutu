#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""| r7scanpoll   (run by the scheduled search "Rapid7 CVE - scan job poller", every minute)

Moves scan jobs through: Requested -> Running -> Collecting -> Finished (or Failed).
  Requested : re-checks the requester's capability and the server limit, then starts
              one Rapid7 scan per site with the scan account.
  Running   : GET /api/3/scans/{id} for each scan until all are finished/stopped/error.
  Collecting: re-reads software and the CVE's findings for each target and compares
              them with the snapshot saved at launch.
Every state change and each server result is written to the index
(sourcetype rapid7:vm:scan_job and rapid7:vm:scan_result).
"""
from __future__ import absolute_import

import json
import sys

import r7_engines as E
import r7_lib as L
from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators

ACTIVE = ["Requested", "Running", "Collecting"]


@Configuration(type="reporting")
class R7ScanPoll(GeneratingCommand):
    max_jobs = Option(require=False, default=20, validate=validators.Integer(1, 200))

    @L.safe
    def generate(self):
        svc = L.command_service(self)
        settings = L.load_settings(svc)
        jobs = L.kv(svc, L.SCAN_JOBS)
        active = jobs.query(query=json.dumps({"status": {"$in": ACTIVE}}), sort="created:1",
                            limit=int(self.max_jobs))
        engines = E.cached(svc)
        stale = True
        if engines:
            ref = L.parse_date(next(iter(engines.values())).get("refreshed"))
            stale = not ref or (L.utcnow() - ref).total_seconds() > 300
        actions_kv, sol_kv = L.kv(svc, "r7_asset_actions"), L.kv(svc, "r7_solution_requests")
        approved = actions_kv.query(query=json.dumps({"status": "Approved"}), limit=20)
        sol_pending = sol_kv.query(query=json.dumps({"status": "Pending"}), limit=50)
        if not active and not stale and not approved and not sol_pending:
            yield {"job_id": "", "status": "idle", "message": "No active scan jobs"}
            return
        try:
            client = L.make_client(svc, settings, role="scan")
        except Exception as e:
            for j in active:
                yield {"job_id": j["job_id"], "status": j["status"], "message": "Cannot reach Rapid7: %s" % e}
            return
        try:
            # engine load: every run while jobs are active, otherwise every 5 minutes
            engines = E.refresh(svc, client, jobs)
        except Exception as e:
            self.write_warning("Cannot read scan engines: %s" % e)
        for a in approved:
            yield self._do_action(svc, client, actions_kv, a)
        if sol_pending:
            yield self._do_solutions(svc, client, sol_kv, sol_pending)
        if not active:
            yield {"job_id": "", "status": "idle", "message": "No active scan jobs"}
            return
        self.engines, self.limit, self._svc = engines, int(settings.get("max_assets_per_engine") or 5), svc
        index = settings["index"]
        for job in active:
            before = job["status"]
            try:
                if job["status"] == "Requested":
                    self._launch(svc, settings, client, job)
                elif job["status"] == "Running":
                    self._poll(settings, client, job)
                if job["status"] == "Collecting":
                    self._collect(client, job)
            except Exception as e:
                job["status"], job["error"] = "Failed", str(e)[:1000]
            job["updated"] = L.iso(L.utcnow())
            jobs.batch_save(L.clean_doc(job))
            if job["status"] != before:
                self._emit_job(svc, index, job)
                if job["status"] == "Finished":
                    self._emit_results(svc, index, job)
            yield {"job_id": job["job_id"], "status": job["status"], "previous": before,
                   "message": job.get("error") or ""}

    # ------------------------------------------------------------------
    @staticmethod
    def _do_action(svc, client, kv, a):
        """Carry out an approved delete / tag request in Rapid7, asset by asset."""
        a["status"], a["done_at"], a["done_by"] = "In progress", L.iso(L.utcnow()), "poller (approved by %s)" % a.get("approved_by")
        kv.batch_save(L.clean_doc(a))
        ok, failed, results = 0, 0, []
        tag_id = None
        try:
            if a.get("action_type") == "tag":
                tag_id = client.tag_id(a.get("tag"))
        except Exception as e:
            results.append("tag lookup failed: %s" % str(e)[:200])
        for asset in a.get("assets") or []:
            aid = asset.get("asset_id")
            try:
                if a.get("action_type") == "delete":
                    client.delete_asset(aid)
                elif tag_id:
                    client.tag_asset(aid, tag_id)
                else:
                    raise RuntimeError("no tag id")
                ok += 1
                results.append("%s: done" % (asset.get("hostname") or aid))
            except Exception as e:
                failed += 1
                results.append("%s: failed (%s)" % (asset.get("hostname") or aid, str(e)[:150]))
        a.update({"status": "Done" if not failed else ("Done with errors" if ok else "Failed"),
                  "done_at": L.iso(L.utcnow()), "result": "%d done, %d failed. %s" % (ok, failed, "; ".join(results)[:3000])})
        kv.batch_save(L.clean_doc(a))
        return {"job_id": a.get("id"), "status": a["status"], "previous": "Approved", "message": a["result"][:300]}

    @staticmethod
    def _do_solutions(svc, client, kv, pending):
        """Fetch Rapid7 fixes asked for on the All CVEs page (check-level and per server) into r7_solutions."""
        cache = L.kv(svc, "r7_solutions")
        n = 0
        for req in pending:
            try:
                vid, aid = req.get("vuln_id"), req.get("asset_id") or ""
                sols = client.asset_solution(aid, vid) if aid else [client.solution(x.get("id") if isinstance(x, dict) else x)
                                                                     for x in client.vuln_solutions(vid)][:10]
                if aid and sols and not sols[0].get("summary"):
                    sols = [client.solution(x.get("id")) for x in sols[:3] if x.get("id")]
                rows = []
                for sol in sols:
                    typ, summary, steps = L.solution_text(sol or {})
                    if summary or steps:
                        rows.append({"type": typ, "summary": summary[:1000], "steps": steps[:4000]})
                cache.batch_save({"_key": ("%s__%s" % (vid, aid))[:500], "vuln_id": vid, "asset_id": aid,
                                  "solutions": rows, "fetched": L.iso(L.utcnow())})
                req["status"] = "Done"
            except Exception as e:
                req["status"], req["error"] = "Failed", str(e)[:300]
            kv.batch_save(L.clean_doc(req))
            n += 1
        return {"job_id": "", "status": "solutions", "previous": "", "message": "%d fix lookups done" % n}

    def _launch(self, svc, settings, client, job):
        cap = settings["rescan_capability"]
        if cap not in L.user_capabilities(svc, job.get("launched_by")):
            raise PermissionError("%s does not have the %s capability" % (job.get("launched_by"), cap))
        n = len(job.get("targets") or [])
        if n == 0 or n > int(settings["max_servers_per_job"]):
            raise ValueError("Job has %d servers; limit is %s" % (n, settings["max_servers_per_job"]))
        started, waiting = self._start(client, job)
        if started == 0 and waiting:
            job["waiting"] = "Waiting for a free scan engine (limit %d assets per engine)" % self.limit
            return  # stays Requested; retried next minute
        if started == 0:
            raise RuntimeError("No Rapid7 scan could be started: %s"
                               % "; ".join(g.get("error", "") for g in job.get("groups") or []))
        job["status"], job["launched"] = "Running", L.iso(L.utcnow())

    def _start(self, client, job):
        """Start the groups that fit the engines' free slots; the rest stay queued."""
        groups = job.get("groups") or []
        to_start, waiting = E.assign(groups, job.get("engine") or "site", getattr(self, "engines", {}),
                                     getattr(self, "limit", 5))
        name = ("Splunk %s %s" % (job["job_id"], job.get("cve") or job.get("software") or "")).strip()[:100]
        new_groups, started = [], 0
        for g, hosts, eid in to_start:
            part = dict(g, hosts=hosts, engine_id=eid, error="",
                        engine=(getattr(self, "engines", {}).get(eid) or {}).get("name", eid) if eid else "site default")
            try:
                part["scan_id"] = str(client.start_site_scan(g["site_id"], hosts, name, job.get("template_id") or "", eid))
                part["scan_status"], part["started"] = "dispatched", L.iso(L.utcnow())
                started += 1
                if eid and eid in getattr(self, "engines", {}):
                    self.engines[eid]["running_assets"] = int(self.engines[eid].get("running_assets") or 0) + len(hosts)
                    self.engines[eid]["scans_text"] = "; ".join(x for x in [self.engines[eid].get("scans_text"),
                        "%s · %s · %d assets · starting" % (job["job_id"], g.get("site_name"), len(hosts))] if x)
            except Exception as e:
                part["scan_id"], part["scan_status"], part["error"] = "", "error", str(e)[:500]
            new_groups.append(part)
            g["hosts"] = [h for h in g["hosts"] if h not in hosts]
        for g in groups:
            if g.get("scan_id") or g.get("hosts"):
                if not g.get("scan_id"):
                    g["scan_status"] = "queued" if id(g) in waiting or g.get("hosts") else g.get("scan_status")
                new_groups.append(g)
        # launched groups first, queued groups after
        job["groups"] = sorted(new_groups, key=lambda x: (not x.get("scan_id"), x.get("site_name") or ""))
        if started:
            job.pop("waiting", None)
            E.save(None if not hasattr(self, "_svc") else self._svc, getattr(self, "engines", {}))
        return started, sum(len(g.get("hosts") or []) for g in job["groups"] if not g.get("scan_id")
                            and g.get("scan_status") != "error")

    def _poll(self, settings, client, job):
        queued = any(not g.get("scan_id") and g.get("scan_status") == "queued" for g in job.get("groups") or [])
        if queued:
            self._start(client, job)
        done = not any(not g.get("scan_id") and g.get("scan_status") == "queued" for g in job.get("groups") or [])
        for g in job.get("groups") or []:
            if not g.get("scan_id") or g.get("scan_status") in L.TERMINAL_SCAN_STATES:
                continue
            s = client.scan(g["scan_id"])
            g["scan_status"] = str(s.get("status") or "").lower()
            g["assets"] = s.get("assets")
            g["engine"] = s.get("engineName") or s.get("engineId") or ""
            if g["scan_status"] not in L.TERMINAL_SCAN_STATES:
                done = False
        launched = L.parse_date(job.get("launched") or job.get("created"))
        hours = (L.utcnow() - launched).total_seconds() / 3600.0 if launched else 0
        if not done and hours > float(settings["max_job_hours"]):
            raise RuntimeError("Timed out after %.1f h waiting for Rapid7 scans" % hours)
        if done:
            if not any(g.get("scan_status") == "finished" for g in job.get("groups") or []):
                raise RuntimeError("No Rapid7 scan finished: %s" % ", ".join(
                    "%s=%s" % (g.get("scan_id"), g.get("scan_status")) for g in job.get("groups") or []))
            job["status"], job["scans_done"] = "Collecting", L.iso(L.utcnow())

    def _collect(self, client, job):
        scan_ids = set(str(g.get("scan_id")) for g in job.get("groups") or [] if g.get("scan_id"))
        has_check = bool(job.get("has_check"))
        results = []
        for t in job.get("targets") or []:
            aid = t["asset_id"]
            asset = client.asset(aid) or {}
            assessed = bool(scan_ids & L.asset_scan_ids(asset))
            sw = client.asset_software(aid)
            match = [L.software_row(x) for x in sw
                     if job.get("software") and L.software_matches(job["software"], x.get("vendor"), x.get("product"))]
            versions = sorted(set(m["version"] for m in match if m["version"]),
                              key=lambda v: L.version_parts(v), reverse=True)
            vuln = None
            if has_check and assessed:
                vuln = any(client.asset_has_vuln(aid, vid) for vid in job.get("vuln_ids") or [])
            after = {"installed": bool(match), "version": versions[0] if versions else "",
                     "r7_vulnerable": vuln, "assessed": assessed, "credentialed": len(sw) > 0}
            before = t.get("before") or {}
            cmp_ = L.compare_result(before, after, has_check, software_selected=bool(job.get("software")),
                                    cve_selected=bool(job.get("cve")))
            last = L.asset_last_scan(asset)
            rs = L.range_status(after["version"], job.get("ranges")) if (after["version"] and job.get("ranges")) else ""
            results.append(dict(cmp_, asset_id=aid, hostname=t.get("hostname"), ip=t.get("ip"),
                                env_label=t.get("env_label"), appname=t.get("appname"),
                                version_before=before.get("version") or "", last_scan_before=before.get("last_scan") or "",
                                version_after=after["version"] or ("not installed" if job.get("software") and after["credentialed"] and assessed else ""),
                                all_versions_after=versions, range_status_after=rs,
                                scan_login="OK" if after["credentialed"] else "No software data (login failed?)",
                                assessed_by_this_job=assessed, last_scan_after=L.iso(last)))
        job["results"] = results
        job["status"], job["finished"] = "Finished", L.iso(L.utcnow())

    # ------------------------------------------------------------------
    @staticmethod
    def _emit_job(svc, index, job):
        ev = dict((k, job.get(k)) for k in ("job_id", "status", "cve", "software", "ranges", "reason",
                                             "launched_by", "launched_from", "created", "launched", "finished",
                                             "error", "scope", "env", "app"))
        ev["servers"] = len(job.get("targets") or [])
        ev["scans"] = [{"site": g.get("site_name"), "scan_id": g.get("scan_id"), "status": g.get("scan_status")}
                       for g in job.get("groups") or []]
        if job.get("results"):
            counts = {}
            for r in job["results"]:
                counts[r["cve_result"]] = counts.get(r["cve_result"], 0) + 1
            ev["result_counts"] = counts
        _submit(svc, index, ev, "rapid7:vm:scan_job")

    @staticmethod
    def _emit_results(svc, index, job):
        for r in job.get("results") or []:
            ev = dict(r, job_id=job["job_id"], cve=job.get("cve"), software=job.get("software"),
                      launched_by=job.get("launched_by"))
            _submit(svc, index, ev, "rapid7:vm:scan_result")


def _submit(svc, index, event, sourcetype):
    try:
        svc.indexes[index].submit(json.dumps(event), sourcetype=sourcetype, source="r7scanpoll")
    except Exception:
        pass  # KV store keeps the job; index write is best effort


if __name__ == "__main__":
    dispatch(R7ScanPoll, sys.argv, sys.stdin, sys.stdout, __name__)
