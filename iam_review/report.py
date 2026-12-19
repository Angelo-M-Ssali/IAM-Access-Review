"""Write the results: a CSV for records and a one-page dashboard for the reviewer."""
import csv
import json
from pathlib import Path

from .rules import CHECKS


def write_csv(findings, path):
    columns = ["id", "severity", "check", "control", "account", "environment", "action", "evidence"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerow(columns)
        for x in findings:
            info = CHECKS[x["check"]]
            out.writerow([x["id"], x["severity"], info["name"], info["control"], x["account"],
                          x["environment"], x["action"], x["evidence"]])


def write_dashboard(findings, people, accounts, sign_ins, as_of, path):
    by_name = {a["account"]: a for a in accounts}
    rows = []
    for x in findings:
        person = people.get(x["person_id"], {})
        rows.append({**{k: v for k, v in x.items() if k != "events"},
                     "name": person.get("name", "Outside source"), "job": person.get("job", ""),
                     "roles": by_name.get(x["account"], {}).get("roles", []),
                     "events": [[e["time"].strftime("%H:%M:%S"), e["account"], e["source_ip"], e["result"]]
                                for e in x["events"]]})
    data = {"as_of": as_of.isoformat(), "accounts": len(accounts), "sign_ins": len(sign_ins),
            "checks": CHECKS, "findings": rows}
    # "<" is escaped so that text in the data can never close the script tag.
    payload = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
    template = (Path(__file__).parent / "template.html").read_text(encoding="utf-8")
    Path(path).write_text(template.replace("__DATA__", payload), encoding="utf-8")
