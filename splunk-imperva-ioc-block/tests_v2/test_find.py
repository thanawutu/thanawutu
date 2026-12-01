"""V2: single Search / add box - impervafind (where are the typed IPs) and the views that use it."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "TA-imperva-ioc-block-v2")
sys.path.insert(0, os.path.join(HERE, "stubs"))
sys.path.insert(0, os.path.join(APP, "bin"))

import auto_unblock as au  # noqa: E402

T0 = 1_790_000_000


def E(cidr, pid, action="BLOCK", name=None, enabled=True, kind="setting"):
    return {"cidr": cidr, "policy_id": pid, "policy_name": name or "Policy %s" % pid, "policy_type": "ACL",
            "action": action, "kind": kind, "enabled": enabled}


ENTRIES = [E("185.220.101.47", "1000001", name="Block DDoS policy"),
           E("54.245.198.114", "2169031", name="BlockIOCsFromSplunk"),
           E("20.20.20.20", "1000002", action="ALLOW", name="Allow partner DC"),
           E("45.95.147.0/24", "1000003", name="Block IOC attack"),
           E("1.1.1.1", "1000009", enabled=False)]


class TestFind(unittest.TestCase):
    def setUp(self):
        import impervafind as c
        import impervapolicycheck as pc
        self.c, self.pc = c, pc
        self.saved = pc.load_entries
        pc.load_entries = lambda sk, conf, log, force=False: (ENTRIES, ["2169031"], "cache")
        self.kv = {
            "imperva_block_registry": [
                {"_key": "2169031_54.245.198.114", "site_id": "2169031", "ip": "54.245.198.114", "status": "blocked",
                 "blocked_at": T0, "blocked_by": "analyst01", "incident_no": "1000090", "comment": "credential stuffing"},
                {"_key": "2169031_8.8.4.4", "site_id": "2169031", "ip": "8.8.4.4", "status": "blocked",
                 "blocked_at": T0, "blocked_by": "analyst02", "incident_no": "1000140", "comment": "just blocked"},
                {"_key": "2169031_9.9.9.9", "site_id": "2169031", "ip": "9.9.9.9", "status": "unblocked"}],
            "imperva_ioc_dismissed": [{"_key": "77.88.8.8", "ip": "77.88.8.8", "dismissed_by": "analyst02",
                                       "dismissed_at": T0, "incident_no": "-", "reason": "quiet"}],
            au.STATE: [{"_key": au.entry_key("1000001", "185.220.101.47"), "first_listed": T0}],
        }

        def kv_query(sk, col, q):
            docs = self.kv.get(col, [])
            if "ip" in q:
                return [d for d in docs if d.get("ip") in q["ip"]["$in"]]
            return [d for d in docs if d.get("_key") in q["_key"]["$in"]]
        c.kv_query = kv_query
        c.kv_list = lambda sk, col: list(self.kv.get(col, []))
        c.load_conf_stanza = lambda sk, conf, stanza: {"policy_ids": "2169031", "cloud_providers": "amazon|aws",
                                                       "shared_ip_providers": "wireless",
                                                       "protected_networks": "203.0.113.0/24"}
        self.saved_owners = c.ip_owner.cached_owners
        c.ip_owner.cached_owners = lambda sk, ips, log: dict((ip, {"52.88.145.123": "Amazon.com, Inc."}.get(ip)) for ip in ips)
        self.out = {}
        c.si.outputResults = lambda r: self.out.__setitem__("rows", r)
        c.si.generateErrorResults = lambda m: self.out.__setitem__("err", m)
        c.get_logger = lambda *a: type("L", (), {"info": lambda s, *a: None, "warning": lambda s, *a: None,
                                                  "error": lambda s, *a: None})()

    def tearDown(self):
        self.pc.load_entries = self.saved
        self.c.ip_owner.cached_owners = self.saved_owners

    def run_(self, rows, *argv):
        self.c.si.getOrganizedResults = lambda: (rows, None, {"sessionKey": "k"})
        sys.argv = ["impervafind.py", "field=ip"] + list(argv)
        self.out.clear()
        self.c.main()
        if "err" in self.out:
            raise AssertionError(self.out["err"])
        return dict((r.get("ip") or "text", r) for r in self.out["rows"])

    def lines(self, r):
        return r["find_lines"].split(" ‖ ")

    def test_every_case(self):
        ips = ["185.220.101.47", "54.245.198.114", "20.20.20.20", "45.95.147.236", "1.1.1.1", "8.8.4.4",
               "77.88.8.8", "52.88.145.123", "10.1.2.3", "203.0.113.10"]
        r = self.run_([{"ip": ip} for ip in ips])
        other = self.lines(r["185.220.101.47"])
        self.assertEqual(r["185.220.101.47"]["find_blockable"], "no")
        self.assertTrue(other[0].startswith("no¦already BLOCKED in policy 1000001 Block DDoS policy · on the policy since "), other)
        own = self.lines(r["54.245.198.114"])[0]
        self.assertTrue(own.startswith("no¦already BLOCKED in policy 2169031 BlockIOCsFromSplunk · blocked "), own)
        self.assertIn("by analyst01 · ticket 1000090", own)
        self.assertEqual((self.lines(r["20.20.20.20"])[0], r["20.20.20.20"]["find_blockable"]),
                         ("al¦ALLOWED by policy 1000002 Allow partner DC (20.20.20.20) - cannot be blocked", "no"))
        self.assertIn("(rule 45.95.147.0/24 - unblock that rule on the Blocked IPs page)", self.lines(r["45.95.147.236"])[0])
        self.assertEqual((self.lines(r["1.1.1.1"]), r["1.1.1.1"]["find_blockable"]),
                         (["ok¦not on the WAF and not blocked from Splunk - can be blocked"], "yes"))   # disabled policy ignored
        self.assertIn("(policy cache refresh pending)", self.lines(r["8.8.4.4"])[0])
        self.assertEqual(r["8.8.4.4"]["find_blockable"], "no")
        nb = self.lines(r["77.88.8.8"])
        self.assertEqual((nb[0][:3], r["77.88.8.8"]["find_blockable"]), ("ok¦", "yes"))
        self.assertTrue(nb[1].startswith("pg¦hidden by Not block (analyst02, ") and nb[1].endswith("- can still be blocked"), nb)
        cl = r["52.88.145.123"]
        self.assertEqual((cl["find_blockable"], cl["find_cloud"]), ("yes", "Amazon.com, Inc."))
        self.assertIn("pg¦cloud provider (Amazon.com, Inc.) - short block: auto unblock after 7 days without an attack", self.lines(cl))
        for bad in ("10.1.2.3", "203.0.113.10"):                 # private / protected network
            self.assertEqual(r[bad]["find_blockable"], "no")
            self.assertTrue(self.lines(r[bad])[0].startswith("no¦cannot be blocked: "), r[bad])

    def test_blocked_ip_can_only_be_unblocked(self):
        ips = ["185.220.101.47", "54.245.198.114", "20.20.20.20", "45.95.147.236", "1.1.1.1", "8.8.4.4",
               "77.88.8.8", "10.1.2.3"]
        r = self.run_([{"ip": ip} for ip in ips])
        got = dict((ip, (r[ip]["find_blockable"], r[ip]["find_unblockable"], r[ip]["find_unblock_policy"])) for ip in ips)
        self.assertEqual(got, {
            "185.220.101.47": ("no", "yes", "1000001"),     # exact rule in another policy: unblock from it
            "54.245.198.114": ("no", "yes", "2169031"),     # exact rule in the own policy
            "20.20.20.20": ("no", "no", "-"),               # allowed: nothing to unblock
            "45.95.147.236": ("no", "no", "-"),             # covered by a CIDR rule: Blocked IPs page
            "1.1.1.1": ("yes", "no", "-"),                  # rule of a disabled policy: not blocked
            "8.8.4.4": ("no", "yes", "2169031"),            # blocked from Splunk, policy cache pending
            "77.88.8.8": ("yes", "no", "-"),                # Not block list only
            "10.1.2.3": ("no", "no", "-")})                 # private, no rule

    def test_rule_of_a_non_public_address_can_still_be_removed(self):
        saved = list(ENTRIES)
        ENTRIES.append(E("203.0.113.77", "2169031", name="BlockIOCsFromSplunk"))   # protected network
        try:
            r = self.run_([{"ip": "203.0.113.77"}])["203.0.113.77"]
        finally:
            ENTRIES[:] = saved
        self.assertEqual((r["find_blockable"], r["find_unblockable"], r["find_unblock_policy"]), ("no", "yes", "2169031"))
        self.assertTrue(self.lines(r)[0].startswith("no¦already BLOCKED in policy 2169031"), r)

    def test_text_row_has_no_actions(self):
        r = self.run_([{"_text": "ddos"}], "text_field=_text")["text"]
        self.assertEqual((r["find_blockable"], r["find_unblockable"], r["find_unblock_policy"], r["find_cloud"]),
                         ("-", "-", "-", "-"))

    def test_text_search_counts(self):
        r = self.run_([{"_text": "1000090"}], "text_field=_text")["text"]
        self.assertEqual(self.lines(r), ["pg¦1 blocked from Splunk (Blocked IPs page)", "pg¦0 IP rules in other WAF policies",
                                         "pg¦0 in the Not block list"])
        r = self.run_([{"_text": "ddos"}], "text_field=_text")["text"]
        self.assertEqual(self.lines(r)[1], "pg¦1 IP rules in other WAF policies")
        r = self.run_([{"_text": "quiet"}], "text_field=_text")["text"]
        self.assertEqual(self.lines(r)[2], "pg¦1 in the Not block list")


class TestViews(unittest.TestCase):
    def read(self, v):
        return open(os.path.join(APP, "default", "data", "ui", "views", v), encoding="utf-8").read()

    def test_find_search_on_both_detection_pages(self):
        for v, p in (("imperva_ioc_block.xml", "d"),):     # Older detections merged into Block (v3.22)
            x = self.read(v)
            self.assertIn('<search id="%s_find">' % p, x)
            self.assertIn("| impervafind field=ip text_field=_text", x)
            self.assertIn('"\\"imperva_no_ip_typed\\""', x)                     # never an unfiltered notable search
            self.assertIn('mvjoin(mvmap(t, "\\"".t."\\""), " OR ")', x)
            self.assertIn("| table ip found find_blockable find_cloud find_unblockable find_unblock_policy find_rule", x)
            self.assertGreaterEqual(x.count("_hit=if(coalesce(_iptok, 0)&gt;0") + x.count("_hit=if(coalesce(_iptok, 0)>0"), 2)
            self.assertIn("Search or add IPs", x)
            # a ticket number typed in -> IPs of the ES findings whose notes have it (also IPs blocked
            # outside Splunk, which no other list has)
            self.assertIn('| where match(_n, "^\\d{5,}\\z") AND match(ithm, "(?i)ITHM "._n."(\\D|\\z)")', x)
            self.assertIn('"\\"imperva_no_ticket_typed\\""', x)
            self.assertIn("ok¦ES finding with this ticket (notes, last 90 days): IP ", x)
            self.assertNotIn("$_n$", x)

    def test_unblock_result_panel_on_both_detection_pages(self):
        for v, p in (("imperva_ioc_block.xml", "d"),):     # Older detections merged into Block (v3.22)
            x = self.read(v)
            self.assertIn('<panel depends="$%s_unb_ips$">' % p, x)
            self.assertIn("| impervaautounblock action=unblock ip=$%s_unb_ips|s$ incident_no=$%s_unb_tk|s$ "
                          "description=$%s_unb_desc|s$" % (p, p, p), x)
            i = x.index('<panel depends="$%s_unb_ips$">' % p)
            panel = x[i:x.index("</panel>", i)]
            self.assertIn("| `imperva_audit_write`", panel)
            self.assertIn('<set token="%s_refresh">$job.sid$</set>' % p, panel)
            self.assertIn('<unset token="%s_unb_ips"></unset>' % p, panel)

    def test_virustotal_is_one_clickable_column(self):
        macros = open(os.path.join(APP, "default", "macros.conf"), encoding="utf-8").read()
        self.assertNotIn('VirusTotal="🔗"', macros)
        self.assertEqual(macros.count("| rename vt_score AS VirusTotal, "), 2)
        x = self.read("imperva_ioc_block.xml")
        self.assertIn("https://www.virustotal.com/gui/ip-address/$row.src|n$", x)
        self.assertNotIn("vt_score AS VT", x)

    def test_older_detections_merged_into_block_with_a_period(self):
        x = self.read("imperva_ioc_block.xml")
        for v, label in (("1", "1 day"), ("7", "7 days"), ("30", "30 days"), ("90", "90 days")):
            self.assertIn('<choice value="%s">%s</choice>' % (v, label), x)
        self.assertIn('<input type="dropdown" token="d_rng" searchWhenChanged="true">', x)
        self.assertIn("<earliest>$d_earliest$</earliest>", x)
        for tok in ('<set token="d_enrich">imperva_ioc_enrich_30d</set>', '<set token="d_win">30d</set>',
                    '<set token="d_earliest">-90d@d</set>', '<set token="d_earliest">-24h</set>'):
            self.assertIn(tok, x)
        self.assertIn("| `$d_enrich$`\n| `imperva_ioc_decision_aid($d_win$)`", x)
        self.assertIn('<condition field="Decision aid (24h)">', x)
        self.assertIn('<condition field="Decision aid (30d)">', x)
        self.assertIn("| `imperva_audit_daily($d_days$)`", x)
        self.assertIn('" · outside the selected period – choose a longer period to list it"', x)
        self.assertNotIn("Older detections\")", x)
        nav = open(os.path.join(APP, "default", "data", "ui", "nav", "default.xml"), encoding="utf-8").read()
        self.assertNotIn("imperva_ioc_history", nav)
        old = self.read("imperva_ioc_history.xml")                              # old bookmarks: a link
        self.assertIn('href="imperva_ioc_block?form.d_rng=30"', old)
        self.assertNotIn("<search", old)

    def test_no_hidden_list_and_hidden_ips_come_back_when_detected_again(self):
        x = self.read("imperva_ioc_block.xml")
        self.assertNotIn("Not blocked (hidden)", x)
        self.assertNotIn("impervadismiss action=remove", x)
        macros = open(os.path.join(APP, "default", "macros.conf"), encoding="utf-8").read()
        self.assertIn("| where isnull(_dismissed_at) OR last_seen > tonumber(_dismissed_at)", macros)

    def test_detection_tables_show_every_ip(self):
        macros = open(os.path.join(APP, "default", "macros.conf"), encoding="utf-8").read()
        base = macros[macros.index("[imperva_ioc_enrich_base]"):]
        base = base[:base.index("iseval")]
        self.assertIn("definition = sort 0 - _sev_rank - count \\", base)
        self.assertNotIn("head", base)                                        # no 50-row limit any more

    def test_command_registered(self):
        self.assertIn("[impervafind]\nfilename = impervafind.py", open(os.path.join(APP, "default", "commands.conf")).read())
        self.assertIn("[commands/impervafind]", open(os.path.join(APP, "metadata", "default.meta")).read())


if __name__ == "__main__":
    unittest.main()
