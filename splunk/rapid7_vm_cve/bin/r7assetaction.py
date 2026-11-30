#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""| r7assetaction action=request|delete|tag|approve|reject|list|done|cancel
                 [hosts=...] [tag=...] [issue=...] [note=...] [id=ACT-...] [request_id=...]

request : "Request fix in Rapid7" for the Rapid7 team (the app never changes sites or the CMDB).
delete  : request deleting the assets from Rapid7. Only assets that are DECOMMISSION / INACTIVE
          in the CMDB or not in the CMDB at all can be requested; WORKING_ACTIVE ones are refused.
tag     : request adding a Rapid7 tag (tag=name) to the assets.
approve : a second person (not the requester) with the asset_action_capability approves a
          delete / tag request; the poller then carries it out in Rapid7 within a minute and
          records the result per asset. reject: the approver refuses it.
"""
from __future__ import absolute_import

import json
import random
import string
import sys

import r7_lib as L
from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators

ACTIONS = "r7_asset_actions"


def new_id():
    return "ACT-%s-%s" % (L.utcnow().strftime("%Y%m%d%H%M%S"),
                          "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(3)))


@Configuration(type="reporting")
class R7AssetAction(GeneratingCommand):
    action = Option(require=False, default="list")
    hosts = Option(require=False)
    issue = Option(require=False, default="")
    tag = Option(require=False, default="")
    note = Option(require=False, default="")
    id = Option(require=False)
    request_id = Option(require=False)
    include_done = Option(require=False, default=True, validate=validators.Boolean())
    limit = Option(require=False, default=200, validate=validators.Integer(1, 5000))

    @L.safe
    def generate(self):
        svc = L.command_service(self)
        kv = L.kv(svc, ACTIONS)
        user = L.command_user(self)
        now = L.iso(L.utcnow())
        act = (self.action or "list").lower()

        if act == "list":
            for d in kv.query(sort="requested_at:-1", limit=int(self.limit)):
                if not self.include_done and d.get("status") in ("Done", "Cancelled"):
                    continue
                yield self._row(d)
            return

        if act == "request":
            hosts = L.split_csv(self.hosts)
            if not hosts:
                raise ValueError("Pick at least one asset (hosts=)")
            if len(hosts) > 500:
                raise ValueError("At most 500 assets per request")
            if self.request_id:
                dup = kv.query(query=json.dumps({"request_id": self.request_id}))
                if dup:
                    yield dict(self._row(dup[0]), message="Already recorded (same request_id)")
                    return
            doc = {"_key": new_id(), "action": "Request fix in Rapid7", "hosts": hosts, "issue": self.issue or "",
                   "note": self.note or "", "status": "Open", "requested_by": user, "requested_at": now,
                   "request_id": self.request_id or "", "done_by": "", "done_at": "", "result": ""}
            doc["id"] = doc["_key"]
            kv.batch_save(doc)
            yield dict(self._row(doc), message="Fix request recorded for the Rapid7 team")
            return

        if act in ("done", "cancel"):
            if not self.id:
                raise ValueError("id= is required")
            d = kv.query_by_id(self.id)
            if not d:
                raise ValueError("Request %s not found" % self.id)
            if d.get("status") in ("Done", "Cancelled"):
                yield dict(self._row(d), message="Already %s" % d.get("status").lower())
                return
            if act == "cancel" and d.get("requested_by") != user:
                raise PermissionError("Only the requester (%s) can cancel this request" % d.get("requested_by"))
            d.update({"status": "Done" if act == "done" else "Cancelled", "done_by": user, "done_at": now,
                      "result": self.note or d.get("result", "")})
            kv.batch_save(L.clean_doc(d))
            yield dict(self._row(d), message="Marked %s" % d["status"].lower())
            return

        if act in ("delete", "tag"):
            for row in self._request_change(svc, kv, user, now, act):
                yield row
            return

        if act in ("approve", "reject"):
            if not self.id:
                raise ValueError("id= is required")
            cap = L.load_settings(svc).get("asset_action_capability") or "rapid7_cve_asset_admin"
            if cap not in L.current_capabilities(svc):
                raise PermissionError("Approving needs the %s capability (role rapid7_cve_asset_admin)" % cap)
            d = kv.query_by_id(self.id)
            if not d:
                raise ValueError("Request %s not found" % self.id)
            if d.get("action_type") not in ("delete", "tag"):
                raise ValueError("Only delete and tag requests need approval")
            if d.get("status") != "Waiting for approval":
                yield dict(self._row(d), message="Not waiting for approval (status %s)" % d.get("status"))
                return
            if d.get("requested_by") == user:
                raise PermissionError("A second person must approve: you requested %s" % self.id)
            d.update({"status": "Approved" if act == "approve" else "Rejected", "approved_by": user,
                      "approved_at": now, "result": self.note or d.get("result", "")})
            kv.batch_save(L.clean_doc(d))
            yield dict(self._row(d), message=("Approved: the poller carries it out in Rapid7 within a minute"
                                              if act == "approve" else "Rejected"))
            return

        raise ValueError("action= must be request, delete, tag, approve, reject, list, done or cancel")

    def _request_change(self, svc, kv, user, now, act):
        import r7_query as Q
        hosts = L.split_csv(self.hosts)
        if not hosts:
            raise ValueError("Pick at least one asset (hosts=)")
        if len(hosts) > 500:
            raise ValueError("At most 500 assets per request")
        if act == "tag" and not (self.tag or "").strip():
            raise ValueError("tag= is required (the Rapid7 tag name)")
        cap = L.load_settings(svc).get("asset_action_capability") or "rapid7_cve_asset_admin"
        if cap not in L.current_capabilities(svc):
            raise PermissionError("Requesting delete / tag needs the %s capability" % cap)
        if self.request_id:
            dup = kv.query(query=json.dumps({"request_id": self.request_id}))
            if dup:
                yield dict(self._row(dup[0]), message="Already recorded (same request_id)")
                return
        settings = L.load_settings(svc)
        rows = Q.host_rows(svc, settings, hosts)
        found, refused = [], []
        for r in rows:
            if act == "delete" and r.get("cmdb_status") == "WORKING_ACTIVE":
                refused.append("%s (WORKING_ACTIVE in CMDB)" % (r.get("hostname") or r.get("ip")))
                continue
            found.append({"asset_id": r["asset_id"], "hostname": r.get("hostname") or "", "ip": r.get("ip") or "",
                          "cmdb_status": r.get("cmdb_status") or ""})
        keys = set(x.lower() for r in rows for x in (r.get("asset_id"), r.get("hostname"), r.get("ip")) if x)
        missing = [h for h in hosts if h.lower() not in keys]
        if not found:
            raise ValueError("Nothing to %s: %s" % (act, "; ".join(refused + ["%s not in the latest Rapid7 data" % m
                                                                          for m in missing]) or "no asset matched"))
        label = "Delete from Rapid7" if act == "delete" else "Tag in Rapid7: %s" % self.tag.strip()
        doc = {"_key": new_id(), "action": label, "action_type": act, "tag": (self.tag or "").strip(),
               "hosts": [a["hostname"] or a["ip"] for a in found], "assets": found, "issue": self.issue or "",
               "note": self.note or "", "status": "Waiting for approval", "requested_by": user, "requested_at": now,
               "request_id": self.request_id or "", "approved_by": "", "approved_at": "", "done_by": "", "done_at": "",
               "result": "", "refused": refused + ["%s not in the latest Rapid7 data" % m for m in missing]}
        doc["id"] = doc["_key"]
        kv.batch_save(doc)
        yield dict(self._row(doc), message="%s request recorded for %d asset(s); a second person must approve it%s"
                   % (label, len(found), (" (refused: %s)" % "; ".join(doc["refused"][:5])) if doc["refused"] else ""))

    @staticmethod
    def _row(d):
        hosts = d.get("hosts") or []
        return {"id": d.get("id") or d.get("_key"), "action": d.get("action"), "assets": len(hosts),
                "hosts": ", ".join(hosts[:20]) + (" …" if len(hosts) > 20 else ""), "issue": d.get("issue"),
                "note": d.get("note"), "status": d.get("status"), "requested_by": d.get("requested_by"),
                "requested_at": d.get("requested_at"), "approved_by": d.get("approved_by", ""),
                "approved_at": d.get("approved_at", ""), "done_by": d.get("done_by"), "done_at": d.get("done_at"),
                "result": d.get("result")}


if __name__ == "__main__":
    dispatch(R7AssetAction, sys.argv, sys.stdin, sys.stdout, __name__)
