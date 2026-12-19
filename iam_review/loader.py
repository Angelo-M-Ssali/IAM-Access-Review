"""Read the input files and turn text into dates, lists, and true/false values."""
import csv
import json
from datetime import date, datetime
from pathlib import Path


def _rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load(folder):
    folder = Path(folder)
    policy = json.loads((folder / "policy.json").read_text(encoding="utf-8"))

    people = {}
    for p in _rows(folder / "people.csv"):
        p["separated_on"] = date.fromisoformat(p["separated_on"]) if p["separated_on"] else None
        people[p["person_id"]] = p

    accounts = _rows(folder / "accounts.csv")
    for a in accounts:
        a["enabled"] = a["enabled"] == "yes"
        a["roles"] = [r for r in a["roles"].split(";") if r]
        a["created"] = date.fromisoformat(a["created"])
        a["last_sign_in"] = date.fromisoformat(a["last_sign_in"]) if a["last_sign_in"] else None
        if a["person_id"] not in people:
            raise ValueError(f"{a['account']} belongs to unknown person {a['person_id']!r}")

    sign_ins = _rows(folder / "sign_ins.csv")
    for s in sign_ins:
        s["time"] = datetime.fromisoformat(s["time"])
    sign_ins.sort(key=lambda s: s["time"])
    return policy, people, accounts, sign_ins
