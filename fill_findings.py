#!/usr/bin/env python3
"""Asks you for a verdict and notes for each hunt and saves them in findings.json."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
res = json.loads((ROOT / "results" / "hunt_results.json").read_text(encoding="utf-8"))
fp = ROOT / "findings.json"
data = json.loads(fp.read_text(encoding="utf-8")) if fp.exists() else {"case": {}, "hunts": {}}
data.setdefault("case", {})
data.setdefault("hunts", {})
VERDICTS = {"1": "Confirmed", "2": "Not observed", "3": "Needs review"}


def filled(v):
    return bool(v) and "FILL IN" not in v


def ask(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        raise SystemExit("\nInput ended. Run the script again to continue (your saved answers are kept).")


print("\nFILL IN YOUR VERDICTS  (press Control + C any time to stop; answers so far are saved)\n")
for r in res:
    cur = data["hunts"].get(r["id"], {})
    print("=" * 70)
    print(f"{r['id']}: {r['name']}   |   hits: {r['hit_count']}   |   ATT&CK: {r['technique']}")
    print(f"Hypothesis: {r['hypothesis']}")
    if r["hit_count"]:
        print(f"First seen: {r['first_seen']}   Last seen: {r['last_seen']}")
        print("Top identities:", ", ".join(f"{k} ({v})" for k, v in r["top_identities"].items()))
        print("Top source IPs:", ", ".join(f"{k} ({v})" for k, v in r["top_source_ips"].items()))
    if filled(cur.get("verdict")) and filled(cur.get("notes")):
        if ask(f"Already filled ({cur['verdict']}). Keep it? [Y/n]: ").lower() != "n":
            continue
    default = "2" if r["hit_count"] == 0 else ""
    while True:
        v = ask("Verdict: 1 = Confirmed, 2 = Not observed, 3 = Needs review" + (f" [{default}]" if default else "") + ": ") or default
        if v in VERDICTS:
            break
        print("Please type 1, 2 or 3.")
    while True:
        n = ask("Notes (2-3 sentences, only what the data shows): ")
        if n and "FILL IN" not in n:
            break
        print("Notes cannot be empty.")
    data["hunts"][r["id"]] = {"verdict": VERDICTS[v], "notes": n}
    fp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

print("=" * 70)
cur = data["case"].get("overall_conclusion", "")
if not filled(cur) or ask("Overall conclusion already filled. Keep it? [Y/n]: ").lower() == "n":
    while True:
        c = ask("Overall conclusion (2 sentences: which hunts connect into one attack chain?): ")
        if c and "FILL IN" not in c:
            data["case"]["overall_conclusion"] = c
            break
        print("Conclusion cannot be empty.")
fp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
print("\nSaved findings.json")
left = "FILL IN" in fp.read_text(encoding="utf-8")
print("Placeholders left: " + ("YES, run again" if left else "none. Next: python make_report.py"))
