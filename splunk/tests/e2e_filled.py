# -*- coding: utf-8 -*-
"""Second pass: every dashboard with all search boxes filled in (on top of the defaults)."""
import os, re, sys
import splunk_e2e as E
F = {
 "r7_cve_overview.xml": {"f_q": "Debian", "f_sev": "severity=*", "f_win": "-30d@d", "f_cvss": "4", "f_pubfrom": "2026-10-01",
                         "f_pubto": "2026-11-30", "f_addfrom": "2026-11-01", "f_addto": "2026-11-30", "more": "1"},
 "r7_cve_response.xml": {"cve": "CVE-2004-234603", "cve_id": "CVE-2004-234603", "software": "kernel", "ranges": "< 999", "announced": "2026-11-18", "env": "Prod",
                         "app": "App 1", "ready": "1", "l_aff": "yes", "l_cvss": "4", "l_pub": "2000-01-01", "l_pubto": "2026-12-31", "l_add": "2000-01-01", "l_sev": "cs", "l_win": "-30d@d",
                         "s_q": "srv", "s_verdict": "*", "only": "true", "hosts": "10000,10001", "preview_nonce": "x",
                         "engine": "auto", "sel_sw": "kernel", "more": "1", "job_id": "JOB-20261130155936-BJAW"},
 "r7_impacted_assets.xml": {"f_q": "srv00", "f_env": "Prod*", "f_cve": "CVE-2004",
                            "cve_join": '| join type=inner asset_id [search `r7_latest(rapid7:vm:asset_vuln)` [| inputlookup r7_vuln_catalog_lookup | search cves_str="*CVE-2004-2346*" | fields vuln_id | rename vuln_id as search | format] | fields asset_id]',
                            "sw_join": '| join type=inner asset_id [| inputlookup r7_software.csv | search product="*OpenSSH*" | stats count by asset_id | fields asset_id]',
                            "f_sev": "critical>0", "asset": "10000", "asset_name": "srv0000", "d_q": "CVE", "d_sev": "Critical",
                            "d_cvss": "7", "r_hosts": "10000,10001", "preview_nonce": "x", "engine": "auto", "more": "1",
                            "job_id": "JOB-20261130155936-BJAW"},
 "r7_inventory.xml": {"inv_q": "open", "kind": "Software", "env": "Prod*", "ranges": "< 9.8", "announced": "2026-11-18",
                      "product": "OpenSSH", "asset": "10000", "asset_name": "srv0000", "hosts": "10000", "preview_nonce": "x",
                      "engine": "auto", "more": "1", "job_id": "JOB-20261130155936-BJAW"},
 "r7_scan_jobs.xml": {"j_q": "engine", "j_status": "Finished", "j_from": "2026-11-01", "job": "JOB-20261130155936-BJAW", "more": "1"},
 "r7_cmdb_changes.xml": {"range": "-90d", "c_q": "SRV", "c_from": "2026-11-01", "change": "*", "more": "1"},
 "r7_saved_cves.xml": {"closed": "true", "w_q": "CVE", "w_cvss": "0", "w_pub": "2026-01-01", "w_add": "2026-01-01",
                       "cve": "CVE-2026-150000", "env": "Prod · DC,Prod · DR", "app": "App 1", "scope": "all", "preview_nonce": "x",
                       "engine": "auto", "job_id": "JOB-20261130155936-BJAW"},
 "r7_asset_management.xml": {"status": "*", "cat": '(device_category="SERVER" OR device_category="NETWORK")', "envc": "PROD",
                             "gap_group": "Network", "am_q": "SRV", "issue": "Environment differs",
                             "req_issue": "Environment differs", "appr_id": "none", "act_type": "tag", "act_hosts": "10001",
                             "more": "1"},
}
views = os.path.join(E.APPDIR, "default", "data", "ui", "views")
tot = {"ok  ": 0, "WARN": 0, "FAIL": 0}
for f, toks in F.items():
    print("--", f)
    for i, (q, e, l) in enumerate(E.dashboard_searches(os.path.join(views, f), toks)):
        if re.search(r"action=\"?(done|request|add|delete|tag|approve|reject)\b|dryrun=false|r7scanpoll|r7catalog", q):
            continue
        r = E.run(q, e, l, label="%s #%d %s" % (f, i, q.strip().splitlines()[0][:80]))
        tot[E.report(r)] += 1
print("== summary", tot)
