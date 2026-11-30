# Rapid7 VM CVE Response (Splunk app 1.2.0)

CVE impact, software and OS inventory, rescans launched from Splunk with
before/after results, saved CVEs and CMDB changes, for Rapid7 InsightVM.

It is a companion to your existing Rapid7 collector app (v1.0, sites / assets /
scans). It does not change or replace it, and it reads the same `index=rapid7`
and the CMDB lookups used by the "CMDB and Rapid7 Asset Mapping" dashboard.

## What's new in 1.2.1

- **One CVE page.** "New release CVE" and "All CVEs" are now one page, **CVEs** (view `r7_cve_response`, the app's
  home page). It lists every CVE Rapid7 has a check for, any year, **newest release (published date) first**, with
  the tiles from the old overview: published in the last 24 h, CVEs shown, CVEs on your servers, and distinct
  Prod / Non-prod / INFRA servers affected (distinct servers, not a sum). One search box (CVE, title, software,
  vendor, OS); a full CVE ID or a click opens the servers, fix and rescan sections. No Submit button.
  Filters default to All: Severity, Published (any time / 24 h / 7 d / 30 d), Show (all / only on your servers);
  More filters adds CVSS, published from/to, added from, and the software and versions for a CVE Rapid7 has no
  check for yet. The old `r7_cve_overview` view stays only as a pointer to CVEs (bookmarks keep working).
- Lookup `r7_cve_counts.csv` now also holds the server IDs per CVE by environment group (for the tiles), and
  `r7_all_cves.csv` is sorted by published date.
- Fixed: the overview tiles over-counted servers and "your servers' OS" ran together (join flattened multivalue
  fields).
- Software names: a vendor severity label in a check title ("Alma Linux: CVE-...: Important: webkit2gtk3 ...")
  is no longer taken as the software name; entries already in the catalog are corrected at search time.
- Software & OS inventory: range status shows "-" until vulnerable versions are entered (was "Not in range").
- Rescans launched from the CVEs page show "CVEs" as their origin on Scan jobs.

## What's new in 1.2.0

Pages (renamed, one search box per page, "More filters" for the rest, Clear resets the page):
- **New release CVE** (was CVE impact overview): software coverage removed; Severity, CVSS, published and added
  next to the title.
- **All CVEs** (was CVE response): every CVE Rapid7 has a check for, any year (lookup r7_all_cves.csv, hourly).
  Section 2 follows the selected CVE's software or OS. "Rapid7 fix" shows Rapid7's solution for all servers and for
  the servers picked. Rescans choose a scan engine.
- **Vulnerability by Assets** (was Impacted assets): first found, days open and ports per open CVE.
- **Software & OS inventory**: every OS and software; search an asset name or IP for its OS, all software and all
  services (with vulnerabilities per service).
- **Scan jobs**: "Scan engines now" panel: each engine's load against the limit (every scan running in Rapid7 counts).
- **Asset management**: delete or tag assets in Rapid7 with a second approver.

Data and actions (all from the search head, no new Rapid7 calls on the forwarder):
- **Full check catalog** (`| r7catalog`, scheduled "Rapid7 CVE - vuln catalog" every 15 min): all Rapid7 checks in
  the KV store, loaded in resumable chunks, then synced daily. Not indexed (no license), not dropped by retention.
  Tested with 595,665 checks.
- **CVE safety net**: server findings are also matched by the CVE in the Rapid7 check ID, with a warning when the
  catalog lacks the check (so a missing check can no longer give "no affected servers").
- **Software** from the existing InsightVM asset feed (`rapid7:insightvm:asset`), else this app's collector
  (lookup r7_software.csv, hourly). **Services** from the collector's asset pages (`rapid7:vm:service`, no extra calls).
- **Findings detail**: first-found date and ports per finding (about 1.8 x the size of the old findings events;
  set findings_detail = false to keep the old format).
- **Scan engines**: least busy first; at most max_assets_per_engine (5) assets per engine at once; "auto" splits a
  large rescan over the least busy engines and queues the rest; full or offline engines are not offered.
- **Delete / tag in Rapid7**: requested by one person, approved by another (role rapid7_cve_asset_admin), carried
  out by the poller; delete refuses assets that are WORKING_ACTIVE in the CMDB.
- Scheduled searches do nothing on a forwarder (no need to disable them there).

## What's new in 1.1.12

Rescans now run directly from the search head (no forwarder executor): verified in production on
2026-11-27 with two servers (Rapid7 scans 249943 and 249944, "Rescanned", login OK).

- **Fixed (important):** on CVE response, "Which servers" and "Servers" took effect only after Submit, so
  Preview / Run rescan used "All that need a rescan" even when one server was picked. They now apply at once;
  every rescan input on every page does the same.
- **One row per server** in `r7cve` (CVE response, Saved CVEs): a CVE whose software matches several
  components on a server (e.g. Microsoft Windows) gave one row per component, so the server list showed
  "Duplicate values causing conflict", counts were inflated and rescan targets repeated. The row keeps the
  worst-case verdict and lists every matching product and version. `r7rescan` also never targets a server twice.
- **New (30 d)** on Impacted assets counts CVEs **published** in the last 30 days, like the overview (the
  date Rapid7 added the check was inflated by Rapid7's bulk re-add on 2026-11-12).
- **Last scan** on Impacted assets includes rescans from this app as soon as they finish, not only the
  daily collector.
- Page text: scans start within about a minute (no "1.2.0 executor").

## What's new in 1.1.11

- Clicking a CVE (CVE impact overview, Impacted assets) opens **CVE response in the same browser tab** with the CVE
  filled in. The software box is filled only when the value is software (PHP, OpenSSH, kernel); advisory IDs such as
  ELSA-2026-100744 or RHSA-2026:1234 are left out, so the search is not narrowed to nothing.
- **Rescan progress on the same page**: after Run rescan / Rescan selected / Rescan group, a progress panel shows the
  job status (Requested → Running → Finished), each Rapid7 scan while it runs and the before / after result per server
  when it finishes. It refreshes every 30 seconds.
- Preview and rescan buttons do nothing until a server is picked, and say "Pick at least one server first." instead
  of showing an error.
- Lists are no longer cut at 10,000 rows (`sort 0`): the CVE impact overview count, Impacted assets, Inventory and
  Asset management.
- Tested on Splunk 9.4 with production-sized data: every scheduled search, command and panel (98 ok) and every
  panel with search boxes filled in (81 ok); pages clicked through in a browser.

## What's new in 1.1.10

Tested as a whole before release, on Splunk 9.4 with data the size of production (1,655 assets,
91,297 checks, 623,395 findings) and a simulated Rapid7 console: every scheduled search, every
dashboard panel (default and filled-in search boxes), the three collectors, the full rescan cycle
(Requested → Running → Finished, including "CVE fixed" and "Not verified") and the CMDB change tracker.

- A rescan of servers only (no CVE or software, from Impacted assets or Asset management) now reports
  **Rescanned** or **Rescanned, no login** instead of "No Rapid7 check yet" and "Not installed".
- A server that is not in the latest asset data is reported with that reason, using the name you typed.
- Skipped servers in a rescan preview no longer show "Rescan requested".
- Text on the pages now refers to 1.2.0 for the forwarder executor, Rapid7 fixes and first-found dates;
  CMDB changes points to the Asset management tab.

## What's new in 1.1.9

- The hits lookup, the asset summary and the server detail split findings with `stats ... by` instead of
  `mvexpand`, which copied each server's large findings event onto every row and hit the 500 MB mvexpand limit.

## What's new in 1.1.8

- New CVEs are counted by their published (announcement) date, so Rapid7's bulk re-adds cannot inflate the count.
  The latest-10 table on CVE response is still ordered by the date Rapid7 added the check, showing CVEs published
  at most 30 days before that.
- The server-findings lookup runs on the search head (`lookup local=true`), so it no longer waits for indexers to
  receive the updated lookup.

## What's new in 1.1.7

- "New CVE" now means the CVE was published at most 90 days before Rapid7 added the check. Rapid7 re-added
  about 46,700 old checks on 2026-11-12; those no longer count as new (switch "Which CVEs" on the overview to see them).
- The forwarder executor (rescans, delete / tag with a second approver), remediation and first-found dates move to 1.2.0.

## What's new in 1.1.6

- **CVE impact overview** focused on new CVEs: search by CVE, title, software, vendor / platform, OS, CVSS,
  severity, published and added dates; software, platform, Rapid7 check platforms and your servers' OS per CVE.
- **CVE response**: latest 10 new CVEs at the top (newest first, hourly), a hint instead of errors when no CVE
  is given, and search boxes for the server list.
- **Impacted assets** (new tab): open CVEs per server, search by host / IP, application, environment, OS, CVE
  and software, open-CVE list per server, fixes verified by rescan.
- **Asset management** (new tab): replaces "CMDB and Rapid7 Asset Mapping" with the same searches, in sections,
  plus fix requests for the Rapid7 team (`| r7assetaction`). The 343 issue is renamed "In a Rapid7 site, not in CMDB".
- **Search boxes on every tab.**
- New scheduled searches: "Rapid7 CVE - vuln catalog" (daily, KV store) and "Rapid7 CVE - asset summary" (hourly).
- Rescan and asset requests are recorded; they are carried out by the forwarder executor in 1.1.7.

Keep the scheduled reports "CMDB servers", "Merge_MDB master, Rapid7 fallback", "Rapid7 host context lookup"
and the DB Connect CMDB load enabled: Asset management reads the lookups they build.

## What is inside

| Part | Name | Runs on |
|---|---|---|
| Collector | `rapid7_software://` daily: software and OS per asset, plus the asset's site and last scan (`rapid7:vm:software`, `rapid7:vm:asset_site`) | Heavy forwarder |
| Collector | `rapid7_vuln_content://` every 6 h: new and updated Rapid7 checks (`rapid7:vm:vuln_content`) | Heavy forwarder |
| Collector | `rapid7_asset_vulns://` daily: one event per asset with its vulnerability IDs (`rapid7:vm:asset_vuln`) | Heavy forwarder |
| Commands | `r7cve`, `r7rescan`, `r7cvewatch`, `r7scanstatus`, `r7vercheck`, `r7scanpoll` | Search head |
| Scheduled searches | scan job poller (every minute), CMDB change tracker and snapshot (hourly), saved CVE refresh (4-hourly), CMDB history backfill (run once) | Search head |
| Dashboards | CVEs, Vulnerability by Assets, Software & OS inventory, Scan jobs & reports, CMDB changes, Saved CVEs | Search head |
| KV store | `r7_saved_cves`, `r7_scan_jobs`, `r7_cmdb_changes`, `r7_cmdb_prev` | Search head |
| Roles | `rapid7_cve_analyst` (use the app, save CVEs), `rapid7_cve_rescan` (also launch rescans) | Search head |

Every collector run writes a `run_id` on its events and a summary event
`sourcetype=rapid7:vm:run`, so it appears in your "Data sources and freshness" panel.

## How a rescan works

1. A user clicks **Run rescan** (or types `| r7rescan ... dryrun=false`).
   The command checks the `rapid7_cve_rescan` capability and the 50-server
   limit, saves a snapshot of each server (version, Rapid7 finding) and records
   the job as **Requested**. Users never need the Rapid7 password.
2. The poller (scheduled search, every minute, on the search head) starts one
   Rapid7 scan per site with the scan account → **Running**.
3. It checks `GET /api/3/scans/{id}` every minute until every scan is
   finished, stopped or failed → **Collecting**.
4. It re-reads each server's software and the CVE's findings and compares them
   with the snapshot → **Finished**, with per server: software still installed?,
   version change, CVE before/after and the result (CVE fixed, Still vulnerable,
   Newly found, Not vulnerable, Not verified, No Rapid7 check yet).
   "CVE fixed" needs the server to be assessed by this job's scan **and** the
   scan to return software data (login worked); otherwise "Not verified".
5. Results are kept in the KV store and written to the index
   (`rapid7:vm:scan_job`, `rapid7:vm:scan_result`).

A repeated `request_id` never launches twice, and reloading a dashboard never
re-runs a launch.

## Install

### Before you start

1. **Share the CMDB lookups with all apps.** Settings → Lookups → Lookup table
   files: set `cmdb_assets.csv`, `cmdb_ip_map.csv`, `asset_context.csv` and
   `rapid7_host_context.csv` to **Global** (Permissions → All apps).
2. **Firewall:** the search head must reach the Rapid7 console API (usually
   tcp/3780). The forwarder already does.
3. **Rapid7 accounts:** the read-only collector account you already use, and an
   account for rescans with permission to start scans on the relevant sites
   (can be the same account if you accept that).

### 1. Heavy forwarder (SIEMFWDPR01): collectors

1. Apps → Manage apps → Install app from file → `rapid7_vm_cve-1.2.0.tgz`.
2. Create `$SPLUNK_HOME/etc/apps/rapid7_vm_cve/local/rapid7_cve.conf`:
   ```
   [settings]
   console_url = https://<rapid7-console>:3780
   verify_ssl = true
   ca_bundle = /path/to/rapid7-ca.pem
   collector_username = <collector account>
   index = rapid7
   ```
3. Store the password (encrypted by Splunk) in this app:
   ```
   curl -k -u admin https://localhost:8089/servicesNS/nobody/rapid7_vm_cve/storage/passwords \
        -d realm=rapid7_vm_cve -d name=<collector account> -d password='<password>'
   ```
4. Enable the inputs in `local/inputs.conf` (start with software and
   vuln_content; add asset_vulns once those work):
   ```
   [rapid7_software://daily]
   disabled = 0

   [rapid7_vuln_content://every_6h]
   disabled = 0

   [rapid7_asset_vulns://daily]
   disabled = 0
   ```
   Keep your v1.0 `asset_vulns` collector disabled; this app has its own.
5. Restart Splunk on the forwarder. Leave the scheduled searches disabled here.

### 2. Search head: dashboards, commands, rescans

1. Install the same package.
2. `local/rapid7_cve.conf`:
   ```
   [settings]
   console_url = https://<rapid7-console>:3780
   verify_ssl = true
   ca_bundle = /path/to/rapid7-ca.pem
   scan_username = <scan account>
   index = rapid7
   # optional: scan_template_id = full-audit-without-web-spider
   ```
3. Store the scan account password (on the search head; in a search head cluster on one member, it replicates):
   ```
   read -s -p "Rapid7 password: " R7P; echo; curl -k -s -u <splunk admin> \
     https://localhost:8089/servicesNS/nobody/rapid7_vm_cve/storage/passwords \
     -d name=<scan account> -d realm=rapid7_vm_cve --data-urlencode "password=$R7P" -w "HTTP %{http_code}\n"; unset R7P
   ```
   `HTTP 201` = stored. In a search head cluster all members must share `splunk.secret`
   (`sha256sum $SPLUNK_HOME/etc/auth/splunk.secret` gives the same value on each), or the other members
   cannot decrypt it. Every member must reach the console (tcp/3780) and trust its certificate (`ca_bundle`).
4. Settings → Searches, reports, and alerts (app Rapid7 VM CVE Response):
   enable **Rapid7 CVE - scan job poller** and **Rapid7 CVE - saved CVE
   refresh**. The CMDB change tracker and snapshot are enabled by default.
   Optionally run **Rapid7 CVE - CMDB history backfill (run once)** once.
5. Give users roles: `rapid7_cve_analyst` to use the app, `rapid7_cve_rescan`
   to launch rescans.

## Test plan

Run these in Search (app Rapid7 VM CVE Response), in order.

1. Collectors ran (after the first run on the forwarder):
   ```
   index=rapid7 sourcetype=rapid7:vm:run collector IN (software, vuln_content, asset_vulns)
   | table _time collector status events api_calls duration_s error
   ```
2. Version logic:
   ```
   | makeresults count=3 | streamstats count | eval version=case(count=1,"8.1.27",count=2,"8.1.34",count=3,"2.4.6-99.el7")
   | r7vercheck ranges="8.1 < 8.1.34 ; < 2.4.63"
   ```
   Expect In range, Not in range, Check advisory.
3. Software query, no CVE needed: `| r7cve software="OpenSSH" ranges="< 9.8"`
4. Save a CVE and query it:
   ```
   | r7cvewatch action=add cve=CVE-2026-XXXXX announced=2026-11-18 software="PHP" ranges="8.1 < 8.1.34 ; 8.2 < 8.2.29"
   | r7cve cve=CVE-2026-XXXXX env="Non-prod"
   ```
5. Rescan **one non-prod server** first:
   ```
   | r7rescan cve=CVE-2026-XXXXX hosts="<one UAT hostname>" dryrun=true detail=true
   | r7rescan cve=CVE-2026-XXXXX hosts="<one UAT hostname>" dryrun=false
   | r7scanstatus
   | r7scanstatus job=<job id>
   ```
   Within a minute the job moves to Running; the Rapid7 console shows a scan
   named "Splunk JOB-... CVE-...". When it finishes, `r7scanstatus job=...`
   shows the before/after report.
6. Dashboards: open each page from the app menu.

## Settings

All in `local/rapid7_cve.conf` `[settings]` (see `default/rapid7_cve.conf`):
`max_servers_per_job` (50), `stale_days` (7), `max_job_hours` (12),
`scan_template_id` (empty = site default), `threads` (4), `page_size` (500),
`vuln_content_first_days` (30), `vuln_content_overlap_days` (2).

Environment labels come from the macro `r7_env_label`: Prod · DC = `cmdb_class`
PROD, Prod · DR = DR, Non-prod · UAT / SIT / DEV = NONPROD split by `cmdb_env`.
Edit the macro if your `cmdb_env` values differ.

## Known limits in 1.2.0

- The first full catalog load takes several 15-minute runs (about 1,200 API pages of 500 checks); All CVEs and
  CVE lookups are complete once "| r7catalog mode=status" says the full load finished.
- Simple XML drop-downs cannot grey out a choice: full or offline engines are left out of the engine list.
- The All CVEs table shows the newest 50,000 matches; the search box finds any older CVE.
- Version history and software data start when the software collector is
  enabled (the Rapid7 API only returns current software).
- The vulnerability content collector reads 30 days on its first run. Older
  checks are not found by `r7cve` until they are modified again.
- The CMDB history backfill covers `ServerStatus` only; environment history
  needs the `cmdb_class` rules of your "CMDB servers" report.
- Server selection on the dashboards uses a multi-select list, not tick boxes
  in the table as in the mockup.
- AppInspect: 0 errors; 2 Splunk Cloud / Splunk 10 rules (`python.required`)
  not set, which do not affect Splunk Enterprise 9.x.
