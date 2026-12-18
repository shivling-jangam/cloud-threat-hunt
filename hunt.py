#!/usr/bin/env python3
"""Cloud Threat Hunt: hypothesis-driven hunts on AWS CloudTrail logs.

Examples
  python hunt.py --sample                                   # synthetic demo data
  python hunt.py --data ~/Documents/cloud-lab/Sigma-AWS/CloudTrail --explore
  python hunt.py --data ~/Documents/cloud-lab/Sigma-AWS/CloudTrail
  python hunt.py --data ... --timeline-identity svc-backup  # follow one identity (terminal only)
  python hunt.py --data ... --timeline-ip 203.0.113.50      # follow one IP (terminal only)

Outputs (masked: account IDs, access key IDs, last octet of IPv4) go to results/.
"""
import argparse, datetime, gzip, json, re
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent

HUNTS = [
    dict(id="H1", name="Logging tampered with", kind="events",
         hypothesis="An attacker tried to hide their activity by stopping, deleting or changing CloudTrail logging.",
         technique="T1562.008", technique_name="Impair Defenses: Disable or Modify Cloud Logs",
         logic="eventName is StopLogging, DeleteTrail, UpdateTrail or PutEventSelectors",
         events=["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]),
    dict(id="H2", name="New credentials or accounts created", kind="events",
         hypothesis="An attacker created access keys, passwords or users to keep access to the account.",
         technique="T1098.001 / T1136.003", technique_name="Additional Cloud Credentials / Create Cloud Account",
         logic="eventName is CreateAccessKey, CreateLoginProfile, UpdateLoginProfile or CreateUser",
         events=["CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateUser"]),
    dict(id="H3", name="Permissions increased", kind="events",
         hypothesis="An attacker attached or changed policies, or added a user to a group, to gain more privileges.",
         technique="T1098.003", technique_name="Account Manipulation: Additional Cloud Roles",
         logic="eventName is an Attach/Put policy call, CreatePolicyVersion, SetDefaultPolicyVersion or AddUserToGroup",
         events=["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy",
                 "PutGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "AddUserToGroup"]),
    dict(id="H4", name="Secrets read", kind="events",
         hypothesis="An attacker read secrets or parameters from the cloud secret stores.",
         technique="T1555.006", technique_name="Credentials from Password Stores: Cloud Secrets Management Stores",
         logic="eventName is GetSecretValue, GetParameter, GetParameters or GetParametersByPath",
         events=["GetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath"]),
    dict(id="H5", name="Discovery burst", kind="discovery",
         hypothesis="An attacker listed many different resources in a short time to map the environment.",
         technique="T1580", technique_name="Cloud Infrastructure Discovery",
         logic="one identity makes List/Describe/Get calls of many different names inside 10 minutes (threshold set at run time)"),
    dict(id="H6", name="Offensive-tool user agent", kind="ua",
         hypothesis="API calls were made by a known attack or scanning tool rather than a person or normal application.",
         technique="T1078.004", technique_name="Valid Accounts: Cloud Accounts (supporting indicator)",
         logic="userAgent contains pacu, stratus-red-team, kali, nmap, cloudfox or similar tool names"),
    dict(id="H7", name="Compute created", kind="events",
         hypothesis="An attacker launched instances or created key pairs, for example to run their own tools or mine crypto.",
         technique="T1578.002", technique_name="Modify Cloud Compute Infrastructure: Create Cloud Instance",
         logic="eventName is RunInstances, CreateKeyPair or ImportKeyPair",
         events=["RunInstances", "CreateKeyPair", "ImportKeyPair"]),
    dict(id="H8", name="Permission probing (access denied burst)", kind="denied",
         hypothesis="An attacker tried many actions they were not allowed to do, testing what their stolen identity can access.",
         technique="T1580", technique_name="Cloud Infrastructure Discovery (supporting indicator)",
         logic="one identity gets many AccessDenied/Unauthorized errors inside 10 minutes (threshold set at run time)"),
]

UA_PATTERN = r"pacu|stratus-red-team|kali|nmap|cloudfox|pmapper|enumerate-iam|weirdaal|prowler-attack"
ACCT = re.compile(r"(?<!\d)\d{12}(?!\d)")
KEY = re.compile(r"\b(AKIA|ASIA|AIDA|AROA|AIPA|ANPA)[A-Z0-9]{12,20}\b")
IP4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")


def mask(value, ips=True):
    """Hide AWS account IDs, access key IDs and (optionally) the last octet of IPv4 addresses."""
    if not isinstance(value, str):
        return value
    value = ACCT.sub("************", value)
    value = KEY.sub(lambda m: m.group(1) + "****************", value)
    if ips:
        value = IP4.sub(r"\1.x", value)
    return value


# ---------------------------------------------------------------- loading
def iter_files(root):
    root = Path(root).expanduser()
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if p.is_file() and (p.suffix in {".json", ".gz", ".jsonl", ".log"}):
            yield p


def read_text(p):
    if p.suffix == ".gz":
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
            return f.read()
    return p.read_text(encoding="utf-8", errors="replace")


def extract_records(text):
    text = text.strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            if "Records" in obj:
                return [r for r in obj["Records"] if isinstance(r, dict)]
            return [obj] if "eventName" in obj else []
        if isinstance(obj, list):
            return [o for o in obj if isinstance(o, dict) and "eventName" in o]
    except json.JSONDecodeError:
        pass
    recs = []
    for line in text.splitlines():
        line = line.strip().rstrip(",")
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(o, dict):
            if "Records" in o:
                recs.extend(r for r in o["Records"] if isinstance(r, dict))
            elif "eventName" in o:
                recs.append(o)
    return recs


def flatten(r):
    ui = r.get("userIdentity") or {}
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    identity = ui.get("arn") or ui.get("userName") or issuer.get("arn") or ui.get("principalId") or ui.get("type") or "unknown"
    params = r.get("requestParameters")
    return {
        "eventTime": r.get("eventTime"),
        "eventSource": r.get("eventSource"),
        "eventName": r.get("eventName"),
        "awsRegion": r.get("awsRegion"),
        "sourceIPAddress": r.get("sourceIPAddress"),
        "userAgent": (r.get("userAgent") or "")[:160],
        "identityType": ui.get("type"),
        "identity": identity,
        "errorCode": r.get("errorCode"),
        "requestParameters": json.dumps(params, default=str)[:300] if params else "",
    }


def load_events(path):
    rows, nfiles = [], 0
    for p in iter_files(path):
        recs = extract_records(read_text(p))
        if recs:
            nfiles += 1
            rows.extend(flatten(r) for r in recs)
    df = pd.DataFrame(rows)
    if df.empty:
        return df, nfiles
    df["eventTime"] = pd.to_datetime(df["eventTime"], utc=True, errors="coerce")
    df = df.dropna(subset=["eventTime"]).sort_values("eventTime").reset_index(drop=True)
    return df, nfiles


# ---------------------------------------------------------------- hunts
def run_hunts(df, burst=15, denied=10):
    out = []
    names = df["eventName"].fillna("")
    for h in HUNTS:
        k = h["kind"]
        if k == "events":
            hits = df[names.isin(h["events"])]
        elif k == "ua":
            hits = df[df["userAgent"].fillna("").str.contains(UA_PATTERN, case=False, regex=True)]
        elif k == "discovery":
            d = df[names.str.match(r"^(List|Describe|Get)")].copy()
            d["bucket"] = d["eventTime"].dt.floor("10min")
            n = d.groupby(["identity", "bucket"])["eventName"].transform("nunique")
            hits = d[n >= burst].drop(columns="bucket")
        elif k == "denied":
            d = df[df["errorCode"].fillna("").str.contains(r"AccessDenied|Unauthorized", case=False, regex=True)].copy()
            d["bucket"] = d["eventTime"].dt.floor("10min")
            n = d.groupby(["identity", "bucket"])["eventName"].transform("size")
            hits = d[n >= denied].drop(columns="bucket")
        else:
            hits = df.iloc[0:0]
        out.append((h, hits))
    return out


def top(series, n=5, ips=False):
    vc = series.dropna().astype(str).value_counts().head(n)
    return {mask(str(k), ips=True): int(v) for k, v in vc.items()}


def build_summary(df, nfiles, label, mask_ips):
    per_day = df["eventTime"].dt.strftime("%Y-%m-%d").value_counts().sort_index()
    return {
        "data_source": label,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "files_read": int(nfiles),
        "total_events": int(len(df)),
        "first_event": df["eventTime"].min().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "last_event": df["eventTime"].max().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "distinct_identities": int(df["identity"].nunique()),
        "distinct_source_ips": int(df["sourceIPAddress"].nunique()),
        "top_event_names": top(df["eventName"], 10),
        "top_identities": {mask(k, mask_ips): v for k, v in top(df["identity"], 10).items()},
        "top_user_agents": {mask(k, mask_ips): v for k, v in top(df["userAgent"], 8).items()},
        "top_source_ips": {mask(k, mask_ips): v for k, v in top(df["sourceIPAddress"], 8).items()},
        "events_per_day": {k: int(v) for k, v in per_day.items()},
        "masking": {"account_ids": True, "access_key_ids": True, "ipv4_last_octet": bool(mask_ips)},
    }


def write_results(df, nfiles, label, out, burst, denied, mask_ips):
    out = Path(out)
    out.mkdir(exist_ok=True)
    for old in out.glob("hunt_H*.csv"):
        old.unlink()
    results = []
    cols = ["eventTime", "eventSource", "eventName", "awsRegion", "sourceIPAddress", "userAgent",
            "identityType", "identity", "errorCode", "requestParameters"]
    for h, hits in run_hunts(df, burst, denied):
        r = {k: h[k] for k in ("id", "name", "hypothesis", "technique", "technique_name", "logic")}
        r["hit_count"] = int(len(hits))
        if len(hits):
            r["first_seen"] = hits["eventTime"].min().strftime("%Y-%m-%d %H:%M:%S UTC")
            r["last_seen"] = hits["eventTime"].max().strftime("%Y-%m-%d %H:%M:%S UTC")
            r["top_identities"] = {mask(k, mask_ips): v for k, v in top(hits["identity"]).items()}
            r["top_source_ips"] = {mask(k, mask_ips): v for k, v in top(hits["sourceIPAddress"]).items()}
            r["top_event_names"] = top(hits["eventName"])
            sample = hits[cols].head(500).copy()
            sample["eventTime"] = sample["eventTime"].dt.strftime("%Y-%m-%d %H:%M:%S")
            for c in sample.columns:
                sample[c] = sample[c].map(lambda v: mask(v, mask_ips))
            sample.to_csv(out / f"hunt_{h['id']}.csv", index=False)
        results.append(r)
    (out / "hunt_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "summary.json").write_text(json.dumps(build_summary(df, nfiles, label, mask_ips), indent=2), encoding="utf-8")
    return results


def init_findings(label, analyst):
    path = HERE / "findings.json"
    if path.exists():
        return False
    data = {
        "case": {"title": "Cloud Threat Hunt on public CloudTrail data", "analyst": analyst,
                 "date": datetime.date.today().isoformat(), "data_source": label,
                 "overall_conclusion": "FILL IN"},
        "hunts": {h["id"]: {"verdict": "FILL IN", "notes": "FILL IN"} for h in HUNTS},
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return True


def main():
    ap = argparse.ArgumentParser(description="Run cloud threat hunts on CloudTrail logs")
    ap.add_argument("--data", help="folder or file with CloudTrail JSON (.json, .json.gz)")
    ap.add_argument("--sample", action="store_true", help="use the synthetic sample data")
    ap.add_argument("--label", default="", help="name of the data source shown in the report")
    ap.add_argument("--analyst", default="SHIVLING JANGAM")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--burst-threshold", type=int, default=15)
    ap.add_argument("--denied-threshold", type=int, default=10)
    ap.add_argument("--no-mask-ips", action="store_true")
    ap.add_argument("--explore", action="store_true", help="print an overview and stop")
    ap.add_argument("--timeline-identity", default="")
    ap.add_argument("--timeline-ip", default="")
    a = ap.parse_args()

    if a.sample:
        path = HERE / "sample_data" / "sample_cloudtrail.json"
        label = a.label or "SYNTHETIC SAMPLE (made up for testing, not real findings)"
    elif a.data:
        path = a.data
        label = a.label or "Invictus IR Sigma-AWS CloudTrail dataset (MIT license)"
    else:
        ap.error("give --data PATH or --sample")

    df, nfiles = load_events(path)
    if df.empty:
        raise SystemExit("No CloudTrail events found. Check the path (it should contain .json or .json.gz files).")
    print(f"Loaded {len(df)} events from {nfiles} file(s): {df['eventTime'].min()} to {df['eventTime'].max()}")

    if a.timeline_identity or a.timeline_ip:
        t = df
        if a.timeline_identity:
            t = t[t["identity"].str.contains(a.timeline_identity, case=False, regex=False)]
        if a.timeline_ip:
            t = t[t["sourceIPAddress"].fillna("").str.contains(a.timeline_ip, regex=False)]
        show = t[["eventTime", "eventName", "sourceIPAddress", "identity", "errorCode"]].head(200)
        print(show.to_string(index=False))
        print(f"\n{len(t)} matching events (showing up to 200). Terminal only, nothing saved.")
        return

    if a.explore:
        s = build_summary(df, nfiles, label, not a.no_mask_ips)
        for k in ("total_events", "first_event", "last_event", "distinct_identities", "distinct_source_ips"):
            print(f"{k}: {s[k]}")
        for k in ("top_event_names", "top_identities", "top_user_agents", "top_source_ips"):
            print(f"\n{k}:")
            for name, n in s[k].items():
                print(f"  {n:>6}  {name}")
        return

    results = write_results(df, nfiles, label, a.out, a.burst_threshold, a.denied_threshold, not a.no_mask_ips)
    created = init_findings(label, a.analyst)
    print("\nHunt results:")
    for r in results:
        print(f"  {r['id']}  {r['hit_count']:>5} hits  {r['name']}")
    print(f"\nSaved to {a.out}/ (masked). " + ("Created findings.json: fill in your verdicts." if created else "findings.json already exists, kept."))


if __name__ == "__main__":
    main()
