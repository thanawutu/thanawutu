# -*- coding: utf-8 -*-
"""Unit tests for the 1.2.0 features, against a simulated Rapid7 console and an in-memory KV store."""
import json
import os
import sys
import threading
import unittest
from http.server import HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "rapid7_vm_cve", "bin"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "rapid7_vm_cve", "bin", "lib"))
sys.path.insert(0, os.path.dirname(__file__))

import r7_lib as L  # noqa: E402
import r7_engines as E  # noqa: E402
from test_r7 import FakeConsole  # noqa: E402


class MemKV(object):
    store = {}

    def __init__(self, svc, coll):
        self.d = MemKV.store.setdefault(coll, {})

    def query(self, **p):
        items = list(self.d.values())
        if "query" in p:
            flt = json.loads(p["query"]) if isinstance(p["query"], str) else p["query"]
            def ok(x):
                for k, v in flt.items():
                    if isinstance(v, dict) and "$in" in v:
                        if x.get(k) not in v["$in"]:
                            return False
                    elif x.get(k) != v:
                        return False
                return True
            items = [x for x in items if ok(x)]
        return [dict(x) for x in items][:int(p.get("limit") or 100000)]

    def query_by_id(self, k):
        return dict(self.d[k]) if k in self.d else None

    def batch_save(self, *docs):
        for x in docs:
            self.d[x["_key"]] = dict(x)

    def delete_by_id(self, k):
        self.d.pop(k, None)


class Console120(FakeConsole):
    catalog_total = 1234
    active = [{"id": 777, "engineId": 1, "assets": 2, "status": "running", "scanName": "DC1 weekly"},
              {"id": 778, "engineId": 3, "assets": 5, "status": "running"}]
    deleted, tagged, next_scan = [], [], [900]

    def do_GET(self):
        from urllib.parse import urlparse, parse_qs
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        page, size = int(q.get("page", ["0"])[0]), int(q.get("size", ["500"])[0])
        if p == "/api/3/vulnerabilities" and q.get("sort", [""])[0] == "id,ASC":
            n = Console120.catalog_total
            res = []
            for i in range(page * size, min(n, (page + 1) * size)):
                cves = ["CVE-2026-%d" % (100000 + i)] if i % 50 else ["CVE-2017-%d" % (1000000 + j) for j in range(30)]
                res.append({"id": "chk-%06d" % i, "title": "Red Hat: %s: kernel: issue %d" % (cves[0], i), "cves": cves,
                            "severity": "Severe", "cvss": {"v3": {"score": 7.5}}, "published": "2026-01-02T00:00:00Z",
                            "added": "2026-02-03T00:00:00Z", "modified": "2026-03-04T00:00:00Z",
                            "description": {"html": "<p>" + "x" * 500 + "</p>"}})
            return self._send(200, {"resources": res, "page": {"totalPages": (n + size - 1) // size, "totalResources": n}})
        if p == "/api/3/scan_engines":
            return self._send(200, {"resources": [{"id": 1, "name": "RAPISCANPR04", "status": "active", "address": "10.1.1.4"},
                                                  {"id": 2, "name": "RAPISCANPR05", "status": "active"},
                                                  {"id": 3, "name": "RAPISCANPR06", "status": "active"},
                                                  {"id": 4, "name": "RAPISCANPR07", "status": "not-responding"}],
                                    "page": {"totalPages": 1}})
        if p == "/api/3/scans" and q.get("active") == ["true"]:
            return self._send(200, {"resources": Console120.active, "page": {"totalPages": 1}})
        if p == "/api/3/tags":
            return self._send(200, {"resources": [], "page": {"totalPages": 1}})
        if p.endswith("/solutions") and p.startswith("/api/3/vulnerabilities/"):
            return self._send(200, {"resources": ["sol-php"]})
        if p == "/api/3/solutions/sol-php":
            return self._send(200, {"id": "sol-php", "type": "rollup", "summary": {"text": "Upgrade PHP to 8.1.34"},
                                    "steps": {"html": "<p>Run <b>yum update php</b></p>"}})
        if p.endswith("/solution") and p.startswith("/api/3/assets/"):
            return self._send(200, {"resources": [{"id": "sol-php", "type": "rollup",
                                                   "summary": {"text": "Upgrade PHP on this server"},
                                                   "steps": {"text": "dnf update php"}}]})
        if p.startswith("/api/3/assets/") and p.endswith("/vulnerabilities"):
            return self._send(200, {"resources": [
                {"id": "php-cve-2026-20517", "since": "2026-10-01T03:04:05Z", "status": "vulnerable",
                 "results": [{"port": 443, "protocol": "TCP"}, {"port": 80, "protocol": "TCP"}]},
                {"id": "ssh-old", "since": "2025-01-02T00:00:00Z", "results": [{"proof": "no port"}]}],
                "page": {"totalPages": 1}})
        if p == "/api/3/sites/1/assets" and page == 0:
            return self._send(200, {"resources": [{"id": 11, "ip": "10.0.0.11", "hostName": "PRDWEB01", "history": [],
                                                   "services": [{"name": "SSH", "port": 22, "protocol": "tcp",
                                                                 "product": "OpenSSH", "version": "8.7p1"},
                                                                {"name": "HTTP", "port": 8099, "protocol": "tcp",
                                                                 "product": "Tomcat", "version": "9.0.37"}]}],
                                    "page": {"totalPages": 1}})
        return FakeConsole.do_GET(self)

    def do_POST(self):
        if self.path == "/api/3/tags":
            n = int(self.headers.get("Content-Length", 0))
            self.rfile.read(n)
            return self._send(201, {"id": 55})
        if self.path.startswith("/api/3/sites/") and self.path.endswith("/scans"):
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n).decode())
            FakeConsole.posted.append((self.path, body))
            Console120.next_scan[0] += 1
            return self._send(201, {"id": Console120.next_scan[0]})
        return FakeConsole.do_POST(self)

    def do_DELETE(self):
        Console120.deleted.append(self.path)
        return self._send(200, {})

    def do_PUT(self):
        Console120.tagged.append(self.path)
        return self._send(200, {})


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Console120)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.client = L.Rapid7Client("http://127.0.0.1:%d" % cls.srv.server_port, "user", "pass", verify_ssl=False, retries=0)
        cls._kv = L.kv
        L.kv = lambda svc, coll: MemKV(svc, coll)

    @classmethod
    def tearDownClass(cls):
        L.kv = cls._kv
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        MemKV.store = {}
        FakeConsole.posted = []
        Console120.deleted, Console120.tagged = [], []


class CatalogTests(Base):
    def cmd(self, **opts):
        import r7catalog
        c = r7catalog.R7Catalog.__new__(r7catalog.R7Catalog)
        c.mode, c.pages, c.reset = opts.get("mode", "auto"), opts.get("pages"), opts.get("reset", False)
        return c

    def test_full_load_in_chunks_then_up_to_date(self):
        settings = dict(L.load_settings(None), catalog_pages_per_run="2")
        st_kv = MemKV(None, "r7_catalog_state")
        st = {"_key": "state", "mode": "full", "next_page": 0}
        c = self.cmd()
        r1 = c._full(None, self.client, settings, st_kv, st, 500, L.utcnow())
        self.assertEqual((r1["checks_saved_now"], st["next_page"], st["mode"]), (1000, 2, "full"))
        r2 = c._full(None, self.client, settings, st_kv, st, 500, L.utcnow())
        self.assertEqual((r2["checks_saved_now"], st["mode"]), (234, "done"))
        cat = MemKV.store["r7_vuln_catalog"]
        self.assertEqual(len(cat), 1234)
        d = cat["chk-000001"]
        self.assertEqual((d["cves_str"], d["component"], d["platform"], d["rollup"], d["added"]),
                         ("CVE-2026-100001", "kernel", "Red Hat", 0, "2026-02-03"))
        roll = cat["chk-000050"]  # 30 CVEs: rollup, CVE list kept only in cves_search
        self.assertEqual((roll["rollup"], roll["cves_str"]), (1, ""))
        self.assertIn("CVE-2017-1000029", roll["cves_search"])
        self.assertNotIn("description", d)
        self.assertEqual(st["last_sync"], st["full_started"])  # changes during the load come with the first sync

    def test_sync_merges_modified_checks(self):
        settings = L.load_settings(None)
        st_kv = MemKV(None, "r7_catalog_state")
        st = {"_key": "state", "mode": "done", "last_sync": "2026-11-20T00:00:00Z"}
        r = self.cmd(mode="sync")._sync(None, self.client, settings, st_kv, st, 500, L.utcnow(),
                                         L.parse_date(st["last_sync"]))
        # the sorted-by-modified page has the PHP check (modified 2026-11-23) then an old one: stops there
        self.assertEqual(r["checks_saved_now"], 1)
        self.assertIn("php-cve-2026-20517", MemKV.store["r7_vuln_catalog"])


class EngineTests(Base):
    def test_refresh_counts_every_running_scan(self):
        jobs = MemKV(None, L.SCAN_JOBS)
        jobs.batch_save({"_key": "J1", "job_id": "J1", "status": "Running",
                         "groups": [{"scan_id": "777", "hosts": ["a", "b", "c"], "site_name": "PRD+BASS"}]})
        eng = E.refresh(None, self.client, jobs)
        self.assertEqual(eng["1"]["running_assets"], 3)       # this app's scan: the 3 servers it sent
        self.assertEqual(eng["3"]["running_assets"], 5)       # a scan started outside the app counts too
        self.assertIn("Rapid7 scan 778", eng["3"]["scans_text"])
        self.assertEqual((eng["2"]["running_assets"], eng["4"]["status"]), (0, "Offline"))
        opts = E.engine_options(eng, 5, need=3)
        self.assertEqual([o["name"] for o in opts if o["available"]], ["RAPISCANPR05"])  # PR04 has only 2 free
        self.assertEqual(dict((o["name"], o["why"]) for o in opts)["RAPISCANPR06"], "full")
        at_limit = dict((o["name"], o["available"]) for o in E.engine_options(eng, 5, need=0))
        self.assertFalse(at_limit["RAPISCANPR06"])                 # exactly at the limit: full, not offered

    def test_assign_limit_split_and_queue(self):
        eng = {"1": {"status": "Active", "running_assets": 2}, "2": {"status": "Active", "running_assets": 0},
               "3": {"status": "Active", "running_assets": 5}, "4": {"status": "Offline", "running_assets": 0}}
        g = {"site_id": "1", "hosts": ["h%d" % i for i in range(10)], "scan_id": ""}
        start, wait = E.assign([g], "auto", eng, 5)
        self.assertEqual([(len(h), e) for _, h, e in start], [(5, "2"), (3, "1")])  # least busy first
        self.assertEqual(len(wait[id(g)]), 2)                                       # the rest waits
        start, wait = E.assign([dict(g, hosts=["x"])], "3", eng, 5)                 # full engine: nothing starts
        self.assertEqual(start, [])
        start, _ = E.assign([dict(g, hosts=["x", "y"])], "site", eng, 5)            # site default: Rapid7 picks
        self.assertEqual(start[0][2], "")


class PollerEngineTests(Base):
    def job(self, n, engine="auto"):
        return {"job_id": "JOB-E", "status": "Requested", "engine": engine, "launched_by": "analyst1",
                "created": L.iso(L.utcnow()), "template_id": "", "cve": "CVE-2026-20517",
                "groups": [{"site_id": "1", "site_name": "DC1", "hosts": ["10.0.0.%d" % i for i in range(n)],
                            "scan_id": "", "scan_status": "", "error": ""}],
                "targets": [{"asset_id": str(i)} for i in range(n)], "results": []}

    def poller(self, engines):
        import r7scanpoll
        p = r7scanpoll.R7ScanPoll.__new__(r7scanpoll.R7ScanPoll)
        p.engines, p.limit = engines, 5
        return p

    def test_split_over_engines_then_start_queued(self):
        settings = dict(L.load_settings(None), max_servers_per_job="50")
        eng = {"1": {"status": "Active", "running_assets": 2, "name": "PR04"},
               "2": {"status": "Active", "running_assets": 0, "name": "PR05"},
               "3": {"status": "Active", "running_assets": 5, "name": "PR06"}}
        orig = L.user_capabilities
        L.user_capabilities = lambda svc, user: {"rapid7_cve_rescan"}
        try:
            job = self.job(10)
            p = self.poller(eng)
            p._launch(None, settings, self.client, job)
            self.assertEqual(job["status"], "Running")
            started = [g for g in job["groups"] if g.get("scan_id")]
            self.assertEqual(sorted((len(g["hosts"]), g["engine_id"]) for g in started), [(3, "1"), (5, "2")])
            self.assertEqual([b.get("engineId") for _, b in FakeConsole.posted], [2, 1])   # sent to Rapid7
            queued = [g for g in job["groups"] if not g.get("scan_id")]
            self.assertEqual((len(queued), queued[0]["scan_status"], len(queued[0]["hosts"])), (1, "queued", 2))
            # all engines now full: a second job waits instead of failing
            job2 = self.job(1)
            p._launch(None, settings, self.client, job2)
            self.assertEqual((job2["status"], "free scan engine" in job2.get("waiting", "")), ("Requested", True))
            # engines free up: the queued servers of the first job start on the next poll
            p.engines = {"2": {"status": "Active", "running_assets": 0, "name": "PR05"}}
            FakeConsole.scan_status = {}
            p._poll(settings, self.client, job)
            self.assertTrue(all(g.get("scan_id") for g in job["groups"]))
        finally:
            L.user_capabilities = orig


class ActionAndSolutionTests(Base):
    def test_approved_delete_and_tag_are_carried_out(self):
        import r7scanpoll
        kv = MemKV(None, "r7_asset_actions")
        d = {"_key": "ACT-1", "id": "ACT-1", "action_type": "delete", "status": "Approved", "approved_by": "boss",
             "assets": [{"asset_id": "11", "hostname": "OLD1"}, {"asset_id": "12", "hostname": "OLD2"}]}
        out = r7scanpoll.R7ScanPoll._do_action(None, self.client, kv, d)
        self.assertEqual(out["status"], "Done")
        self.assertEqual(Console120.deleted, ["/api/3/assets/11", "/api/3/assets/12"])
        t = {"_key": "ACT-2", "id": "ACT-2", "action_type": "tag", "tag": "Decommissioned", "status": "Approved",
             "approved_by": "boss", "assets": [{"asset_id": "21", "hostname": "DRWEB01"}]}
        r7scanpoll.R7ScanPoll._do_action(None, self.client, kv, t)
        self.assertEqual(Console120.tagged, ["/api/3/assets/21/tags/55"])
        self.assertEqual(kv.query_by_id("ACT-2")["status"], "Done")

    def test_solutions_fetched_and_cleaned(self):
        import r7scanpoll
        reqs = MemKV(None, "r7_solution_requests")
        pend = [{"_key": "php-cve-2026-20517__", "vuln_id": "php-cve-2026-20517", "asset_id": "", "status": "Pending"},
                {"_key": "php-cve-2026-20517__12", "vuln_id": "php-cve-2026-20517", "asset_id": "12", "status": "Pending"}]
        r7scanpoll.R7ScanPoll._do_solutions(None, self.client, reqs, pend)
        cache = MemKV.store["r7_solutions"]
        self.assertEqual(cache["php-cve-2026-20517__"]["solutions"][0],
                         {"type": "rollup", "summary": "Upgrade PHP to 8.1.34", "steps": "Run yum update php"})
        self.assertEqual(cache["php-cve-2026-20517__12"]["solutions"][0]["summary"], "Upgrade PHP on this server")
        self.assertEqual(reqs.query_by_id("php-cve-2026-20517__12")["status"], "Done")


class CollectorTests(Base):
    class EW(object):
        def __init__(self):
            self.events = []

        def write_event(self, ev):
            self.events.append((ev.sourceType, json.loads(ev.data)))

        def log(self, *a):
            pass

    def test_services_and_finding_details(self):
        import r7_collect as C
        ew = self.EW()
        sc = C.SoftwareCollector.__new__(C.SoftwareCollector)
        sc.collect(self.client, dict(L.load_settings(None), collect_software="false"), ew, "rapid7", "R1", None, "x")
        svc = [e for st, e in ew.events if st == "rapid7:vm:service"]
        self.assertEqual(sorted((e["port"], e["name"], e["product"]) for e in svc if e["asset_id"] == "11"),
                         [(22, "SSH", "OpenSSH"), (8099, "HTTP", "Tomcat")])
        site = [e for st, e in ew.events if st == "rapid7:vm:asset_site" and e["asset_id"] == "11"][0]
        self.assertEqual((site["credentialed"], site["software_count"]), ("", ""))  # software calls skipped
        ew = self.EW()
        av = C.AssetVulnCollector.__new__(C.AssetVulnCollector)
        av.collect(self.client, L.load_settings(None), ew, "rapid7", "R1", None, "x")
        e = [x for st, x in ew.events if st == "rapid7:vm:asset_vuln" and x["asset_id"] == "11"][0]
        self.assertEqual(e["vuln_ids"], ["php-cve-2026-20517", "ssh-old"])
        self.assertEqual(e["since"], ["2026-10-01", "2025-01-02"])
        self.assertEqual(e["ports"], ["tcp/443,tcp/80", "-"])


class SafetyNetTests(unittest.TestCase):
    def test_cve_found_in_finding_ids_but_not_prefix(self):
        import r7_query as Q
        orig, orig_run = L.oneshot, Q.latest_run
        Q.latest_run = lambda *a: "R1"
        L.oneshot = lambda svc, spl, **k: [{"vuln_ids": ["redhat_linux-cve-2017-1000253", "x-cve-2017-10002530"]}]
        try:
            self.assertEqual(Q.cve_finding_ids(None, "rapid7", "CVE-2017-1000253"), ["redhat_linux-cve-2017-1000253"])
        finally:
            L.oneshot, Q.latest_run = orig, orig_run


class CatalogComponent(unittest.TestCase):
    def test_component_names(self):
        cases = [("Alma Linux: CVE-2026-130971: Important: webkit2gtk3 security update (Multiple Advisories)", "Alma Linux", "webkit2gtk3"),
                 ("Red Hat: CVE-2024-4577: php: argument injection (RHSA-2024:1)", "Red Hat", "php"),
                 ("Oracle Linux: CVE-2025-1: Moderate: openssl bug fix and enhancement update", "Oracle Linux", "openssl"),
                 ("IBM AIX: python_advisory23 (CVE-2026-115506): Vulnerability in python affects AIX", "IBM AIX", "IBM AIX")]
        for title, plat, want in cases:
            self.assertEqual(L.catalog_component(title, plat), want, title)
        self.assertEqual(L.vuln_catalog_doc({"id": "x", "title": cases[0][0]})["component"], "webkit2gtk3")


if __name__ == "__main__":
    unittest.main()
