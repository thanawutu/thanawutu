# -*- coding: utf-8 -*-
"""Extra 1.2.0 test data, derived from the gen_data.py output (same assets and checks):

- insightvm_asset.json : the existing InsightVM asset feed (sourcetype rapid7:insightvm:asset), one event
                         per asset with its software list, as in production (1,624 of the 1,655 assets)
- service.json         : rapid7:vm:service, the services of each asset (from the collector's asset pages)
- asset_vuln_120.json  : rapid7:vm:asset_vuln with first-found dates and ports (findings_detail = true)

Usage: python3 gen_data_120.py DATADIR   (the folder gen_data.py wrote)
"""
import collections
import datetime as dt
import json
import os
import random
import sys

R = random.Random(120)
D = sys.argv[1]
RUN_SW, RUN_AV = "20261127T020000Z", "20261130T034500Z"
TODAY = dt.date(2026, 11, 27)

assets = [json.loads(l) for l in open(os.path.join(D, "asset_site.json"))]
sw = collections.defaultdict(list)
for l in open(os.path.join(D, "software.json")):
    e = json.loads(l)
    if e.get("type") != "Operating System":
        sw[e["asset_id"]].append(e)

# the feed misses a few assets, as in production (1,624 of 1,655)
skip = set(a["asset_id"] for a in R.sample(assets, 31))
with open(os.path.join(D, "insightvm_asset.json"), "w") as fh:
    for a in assets:
        if a["asset_id"] in skip:
            continue
        soft = [{"description": "%s %s %s" % (s["vendor"], s["product"], s["version"]), "family": "",
                 "id": 1000 + i, "product": s["product"], "type": "Application", "vendor": s["vendor"],
                 "version": s["version"]} for i, s in enumerate(sw.get(a["asset_id"], []))]
        fh.write(json.dumps({"addresses": [{"ip": a["ip"]}], "hostName": a["hostname"], "hostNames": [{"name": a["hostname"]}],
                             "id": int(a["asset_id"]), "ip": a["ip"], "mac": "00:0C:29:00:00:01", "os": a["os"],
                             "riskScore": R.randint(0, 99999), "software": soft, "type": "virtual",
                             "vulnerabilities": {"critical": R.randint(0, 200), "severe": R.randint(0, 400), "total": R.randint(0, 900)}})
                 + "\n")

WIN = [("DCE Endpoint Resolution", 135, "tcp", "", ""), ("CIFS Name Service", 137, "udp", "", ""), ("CIFS", 139, "tcp", "", ""),
       ("CIFS", 445, "tcp", "", ""), ("RDP", 3389, "tcp", "", ""), ("HTTP", 5985, "tcp", "Microsoft-HTTPAPI", "2.0"),
       ("HTTP", 8099, "tcp", "Tomcat", "9.0.37"), ("DCE RPC", 49664, "tcp", "", ""), ("DCE RPC", 49665, "tcp", "", "")]
LNX = [("SSH", 22, "tcp", "OpenSSH", "8.7p1"), ("HTTP", 80, "tcp", "Apache httpd", "2.4.62"), ("HTTPS", 443, "tcp", "Apache httpd", "2.4.62"),
       ("HTTP", 8080, "tcp", "Tomcat", "9.0.98"), ("NTP", 123, "udp", "", ""), ("SNMP", 161, "udp", "net-snmp", "5.9.1")]
NET = [("SSH", 22, "tcp", "Cisco SSH", "2.0"), ("HTTPS", 443, "tcp", "Cisco IOS XE http", ""), ("SNMP", 161, "udp", "", "")]
ports_of = {}
with open(os.path.join(D, "service.json"), "w") as fh:
    for a in assets:
        osn = a["os"]
        lst = WIN if "Windows" in osn else (NET if "Cisco" in osn or "ESXi" in osn else LNX)
        ports_of[a["asset_id"]] = ["%s/%d" % (p, n) for _, n, p, _, _ in lst]
        for name, port, proto, prod, ver in lst:
            fh.write(json.dumps({"asset_id": a["asset_id"], "hostname": a["hostname"], "ip": a["ip"], "last_scan": a["last_scan"],
                                 "run_id": RUN_SW, "port": port, "protocol": proto, "name": name, "product": prod,
                                 "vendor": "", "version": ver, "family": ""}) + "\n")

with open(os.path.join(D, "asset_vuln_120.json"), "w") as out:
    for l in open(os.path.join(D, "asset_vuln.json")):
        e = json.loads(l)
        ids = e["vuln_ids"]
        since = [(TODAY - dt.timedelta(days=R.choice([3, 10, 25, 40, 95, 180, 400]))).isoformat() for _ in ids]
        pl = ports_of.get(e["asset_id"], [])
        ports = [R.choice(pl) if pl and R.random() < 0.6 else "-" for _ in ids]
        ev = collections.OrderedDict([("asset_id", e["asset_id"]), ("hostname", e["hostname"]), ("ip", e["ip"]),
                                      ("last_scan", e["last_scan"]), ("vuln_count", len(ids)), ("run_id", RUN_AV),
                                      ("vuln_ids", ids), ("since", since), ("ports", ports)])
        out.write(json.dumps(ev) + "\n")
print("insightvm_asset, service, asset_vuln_120 written to", D)
