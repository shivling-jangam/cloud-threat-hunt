#!/usr/bin/env python3
"""Builds report/report.md from results/ and findings.json. Run: python make_report.py"""
import datetime, json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
res = json.loads((ROOT / "results" / "hunt_results.json").read_text(encoding="utf-8"))
summ = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))
fpath = ROOT / "findings.json"
find = json.loads(fpath.read_text(encoding="utf-8")) if fpath.exists() else {"case": {}, "hunts": {}}
case = find.get("case", {})


def clean(v, default):
    return default if (not v or "FILL IN" in v) else v


def verdict(i):
    return clean(find.get("hunts", {}).get(i, {}).get("verdict"), "Not reviewed")


def notes(i):
    return clean(find.get("hunts", {}).get(i, {}).get("notes"), "No analyst notes yet.")


hit_hunts = [r for r in res if r["hit_count"]]
synthetic = summ["data_source"].upper().startswith("SYNTHETIC")
analyst = case.get("analyst", "Analyst")
conclusion = clean(case.get("overall_conclusion"),
                   "Automated hits are leads and must be reviewed by the analyst before they are called incidents.")

L = []
L.append("# Cloud Threat Hunt: AWS CloudTrail\n")
if synthetic:
    L.append("> **WARNING: this report was built from SYNTHETIC sample data. It contains no real findings.**\n")
L.append("## 1. Summary")
L.append(f"{summ['total_events']} CloudTrail events from {summ['first_event']} to {summ['last_event']} were hunted with "
         f"{len(res)} hypotheses. {len(hit_hunts)} hunts returned hits. {conclusion}\n")
L.append("## 2. Scope and data")
L.append(f"- Data source: {summ['data_source']}")
L.append(f"- Files read: {summ['files_read']} | Events: {summ['total_events']} | Identities: {summ['distinct_identities']} | Source IPs: {summ['distinct_source_ips']}")
L.append(f"- Time range: {summ['first_event']} to {summ['last_event']}")
L.append(f"- Analyst: {analyst} | Report date: {datetime.date.today().isoformat()}")
L.append("- Privacy: account IDs and access key IDs are hidden, and the last octet of IPv4 addresses is replaced with x.\n")
L.append("## 3. Method")
L.append("Each hunt starts with a hypothesis about attacker behaviour, is translated into a query on CloudTrail fields "
         "(event name, identity, source IP, user agent, error code), and is mapped to MITRE ATT&CK. Hits are leads that the analyst reviews.\n")
L.append("## 4. Hunt results")
L.append("| ID | Hunt | ATT&CK | Hits | Analyst verdict |")
L.append("|---|---|---|---|---|")
for r in res:
    L.append(f"| {r['id']} | {r['name']} | {r['technique']} | {r['hit_count']} | {verdict(r['id'])} |")
L.append("")
L.append("## 5. Findings by hunt")
for r in res:
    L.append(f"### {r['id']}: {r['name']}")
    L.append(f"- Hypothesis: {r['hypothesis']}")
    L.append(f"- Logic: {r['logic']}")
    L.append(f"- ATT&CK: {r['technique']} ({r['technique_name']})")
    L.append(f"- Hits: {r['hit_count']}" + (f" (first {r['first_seen']}, last {r['last_seen']})" if r["hit_count"] else ""))
    if r["hit_count"]:
        L.append("- Top identities: " + ", ".join(f"{k} ({v})" for k, v in r["top_identities"].items()))
        L.append("- Top source IPs: " + ", ".join(f"{k} ({v})" for k, v in r["top_source_ips"].items()))
    L.append(f"- Verdict: {verdict(r['id'])}")
    L.append(f"- Analyst notes: {notes(r['id'])}\n")
L.append("## 6. ATT&CK coverage")
L.append("| Technique | Name | Hunt | Hits |")
L.append("|---|---|---|---|")
for r in res:
    L.append(f"| {r['technique']} | {r['technique_name']} | {r['id']} | {r['hit_count']} |")
L.append("")
L.append("## 7. Recommendations")
L.extend([
    "- Alert immediately on StopLogging, DeleteTrail, UpdateTrail and PutEventSelectors",
    "- Alert on CreateAccessKey, CreateUser and policy attachments, especially outside change windows",
    "- Prefer short-lived credentials and require MFA for sensitive IAM actions",
    "- Alert on discovery bursts and repeated AccessDenied errors from one identity",
    "- Store logs in a separate, write-protected location with log file validation enabled",
    "- Apply least privilege so one stolen identity cannot read secrets or launch compute\n",
])
L.append("## 8. Limitations")
L.extend([
    "- Hits are leads, not confirmed incidents. Thresholds are starting points and need tuning on real data",
    "- Only CloudTrail management events were hunted. Data events (such as S3 object reads) are not included",
    "- Public attack datasets contain simulated attacks, so hits are expected and false-positive rates are not representative of a real environment\n",
])
L.append("## 9. Lessons learned")
L.extend([
    "- A hunt is hypothesis, data, query, result and decision, in that order",
    "- Several weak signals on the same identity (discovery, denied calls, tool user agent) together are stronger than any one alone",
    "- Masking identifiers before publishing keeps a portfolio project safe\n",
])
out = ROOT / "report" / "report.md"
out.parent.mkdir(exist_ok=True)
out.write_text("\n".join(L), encoding="utf-8")
print(f"Wrote {out}")
if synthetic:
    print("WARNING: report built from SYNTHETIC data. Run hunt.py on the real dataset first.")
