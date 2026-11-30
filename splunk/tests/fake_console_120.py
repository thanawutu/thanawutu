"""Simulated Rapid7 console for the 1.2.0 whole-release test on 127.0.0.1:3780 (user / pass):
595,665 checks (the 91,297 of the test data + synthetic ones), scan engines, active scans
(including a scan not started by the app), tags, delete, solutions, and the 3 small sites of test_r7."""
import json
import sys
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import test_r7
import test_120

DATA = sys.argv[1] if len(sys.argv) > 1 else "/home/splunktest/data"
TOTAL = 595665
real = []
for l in open(DATA + "/vuln_content.json"):
    e = json.loads(l)
    real.append({"id": e["vuln_id"], "title": e.get("title"), "cves": e.get("cves") or [], "severity": e.get("severity"),
                 "cvss": {"v3": {"score": e.get("cvss_v3")}}, "published": e.get("published"), "added": e.get("added"),
                 "modified": e.get("modified")})
real.sort(key=lambda x: x["id"])
N_REAL = len(real)
print("real checks", N_REAL, "total", TOTAL, flush=True)


def check(i):
    if i < N_REAL:
        return real[i]
    j = i - N_REAL
    return {"id": "zz-synthetic-%06d" % j, "title": "Synthetic: CVE-2019-%d: legacy component" % (200000 + j),
            "cves": ["CVE-2019-%d" % (200000 + j)], "severity": "Moderate", "cvss": {"v3": {"score": 5.3}},
            "published": "2019-05-01T00:00:00Z", "added": "2019-06-01T00:00:00Z", "modified": "2023-01-01T00:00:00Z",
            "description": {"html": "<p>" + "Long description text. " * 40 + "</p>"}}


class Big(test_120.Console120):
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/api/3/vulnerabilities" and q.get("sort", [""])[0] == "id,ASC":
            page, size = int(q.get("page", ["0"])[0]), int(q.get("size", ["500"])[0])
            res = [check(i) for i in range(page * size, min(TOTAL, (page + 1) * size))]
            return self._send(200, {"resources": res, "page": {"totalPages": (TOTAL + size - 1) // size, "totalResources": TOTAL}})
        return test_120.Console120.do_GET(self)


test_r7.FakeConsole.scan_status = {}
ThreadingHTTPServer(("127.0.0.1", 3780), Big).serve_forever()
