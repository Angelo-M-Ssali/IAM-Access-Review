"""Create the fictional sample data. Problems are planted on purpose so the checks have
something to find. The same seed always gives the same files."""
import csv
import random
from datetime import date, datetime, timedelta
from pathlib import Path

R = random.Random(53)
AS_OF = date(2026, 12, 18)
OUT = Path(__file__).parent / "data"
TOTAL_SIGN_INS = 1531
FIRST = ("Ava Ben Carla Derek Elena Felix Grace Hugo Ivy Jamal Kira Liam Maya Noah Olga Pedro Quinn Rosa Sam Tara "
         "Umar Vera Wes Xena Yusuf Zoe Aaron Bella Cyrus Dana Eli Fiona Gavin Hana Isaac Jade Karl Lena Marco Nina "
         "Omar Paula Reed Sofia Theo Uma Victor Wendy Yara Zane Alma Bruno Celia Dion Esme Frank Gina Henry Iris Joel").split()
LAST = ("Abbott Boyd Castro Dunn Ellis Frost Grant Hale Ingram Joyce Keller Lowe Mercer Nolan Ortega Price Quigley "
        "Rhodes Shaw Tate Underwood Vance Walsh Xiong York Zimmer Archer Blake Conway Drake").split()
BASE = {"Depot Operator": ["Viewer", "Transaction Entry"], "Accountant": ["Viewer", "Transaction Approver"],
        "Inventory Specialist": ["Viewer", "Inventory Manager"], "Shift Supervisor": ["Viewer", "Transaction Entry"],
        "Systems Administrator": ["Viewer", "System Admin"]}
JOBS = (["Depot Operator"] * 26 + ["Accountant"] * 10 + ["Inventory Specialist"] * 12
        + ["Shift Supervisor"] * 8 + ["Systems Administrator"] * 4)

people = [{"person_id": f"P{i + 1:03d}", "name": f"{FIRST[i]} {LAST[(i * 7) % 30]}", "job": JOBS[i], "separated_on": ""}
          for i in range(60)]
accounts = []


def add(i, env):
    p = people[i]
    first, last = p["name"].lower().split()
    suffix = {"Production": "", "Training": ".trn", "Test": ".tst"}[env]
    a = {"account": f"{first}.{last}{suffix}", "person_id": p["person_id"], "environment": env, "enabled": "yes",
         "roles": list(BASE[p["job"]]), "created": (date(2025, 1, 6) + timedelta(days=R.randrange(500))).isoformat(),
         "last_sign_in": ""}
    accounts.append(a)
    return a


prod = [add(i, "Production") for i in range(60)]
training = {i: add(i, "Training") for i in (0, 1, 2, 3, 4, 20, 27, 28, 37, 49)}
test = {i: add(i, "Test") for i in (5, 21, 38, 50, 56, 57, 58)}

# Eight people have left. Five production accounts were disabled correctly; three were missed,
# and so were three training or test accounts.
for i, d in {20: 40, 21: 25, 22: 12, 23: 70, 24: 90, 36: 55, 37: 33, 38: 61}.items():
    people[i]["separated_on"] = (AS_OF - timedelta(days=d)).isoformat()
for i in (20, 21, 23, 24, 36):
    prod[i]["enabled"] = "no"
prod[38]["enabled"] = "yes"
for a in (training[37], ):
    a["enabled"] = "no"
missed = [prod[22], prod[37], prod[38], training[20], test[21], test[38]]

# Roles that people picked up but do not need.
for i in (6, 29, 39, 51):
    prod[i]["roles"].append("System Admin")
for i in (7, 8):
    prod[i]["roles"].append("Inventory Manager")
for i in (30, 40, 41):
    prod[i]["roles"].append("Inventory Manager" if i == 30 else "Transaction Entry")
test[5]["roles"].append("Report Builder")
# Can enter and approve: two operators given approval, two supervisors whose job allows both.
for i in (9, 10, 52, 53):
    prod[i]["roles"].append("Transaction Approver")

# Seventeen accounts nobody has used for more than 35 days; one was never used.
inactive = ([prod[i] for i in (11, 12, 13, 14, 31, 32, 42, 43, 44, 54)]
            + [training[i] for i in (0, 1, 2, 28, 49)] + [test[i] for i in (50, 57)])
for n, a in enumerate(inactive):
    a["last_sign_in"] = (AS_OF - timedelta(days=36 + n * 7)).isoformat()
inactive[-1]["last_sign_in"] = ""

sign_ins = []


def event(a, when, ip, result):
    sign_ins.append({"time": when, "account": a["account"], "source_ip": ip, "result": result})


# Attacks. The 198.51.100.x and 203.0.113.x ranges are reserved for examples.
def attack(a, day, hour, count, ip, then_success):
    t = datetime(2026, 12, day, hour, 4)
    for _ in range(count):
        t += timedelta(seconds=R.randint(15, 38))
        event(a, t, ip, "failure")
    if then_success:
        event(a, t + timedelta(minutes=3), ip, "success")


attack(prod[56], 9, 2, 22, "198.51.100.23", True)
attack(prod[15], 3, 23, 14, "198.51.100.71", False)
attack(prod[33], 11, 4, 17, "198.51.100.88", False)
attack(prod[45], 15, 1, 12, "198.51.100.140", False)
t = datetime(2026, 12, 14, 3, 10)
for a in R.sample([a for a in prod if a["enabled"] == "yes" and a not in inactive + missed], 18):
    t += timedelta(seconds=R.randint(40, 80))
    event(a, t, "203.0.113.66", "failure")

# One missed account was used after its owner left.
event(prod[22], datetime(2026, 12, 10, 20, 41), "198.51.100.9", "success")

# Everyday sign-ins fill the rest, with a wrong password now and then.
normal = [a for a in accounts if a["enabled"] == "yes" and a not in inactive + missed]
ip_of = {a["account"]: f"10.20.{R.randint(1, 6)}.{R.randint(10, 240)}" for a in normal}
queue = list(normal)
while len(sign_ins) < TOTAL_SIGN_INS:
    a = queue.pop() if queue else R.choice(normal)
    when = datetime(2026, 11, 19) + timedelta(days=R.randrange(29), hours=R.randint(6, 18), seconds=R.randrange(3600))
    if len(sign_ins) < TOTAL_SIGN_INS - 1 and not queue and R.random() < 0.06:
        event(a, when - timedelta(seconds=20), ip_of[a["account"]], "failure")
    event(a, when, ip_of[a["account"]], "success")

latest = {}
for s in sign_ins:
    if s["result"] == "success":
        latest[s["account"]] = max(latest.get(s["account"], ""), s["time"].date().isoformat())
left = {p["person_id"]: p["separated_on"] for p in people}
for a in accounts:
    if a["account"] in latest:
        a["last_sign_in"] = latest[a["account"]]
    elif left[a["person_id"]]:
        a["last_sign_in"] = (date.fromisoformat(left[a["person_id"]]) - timedelta(days=1)).isoformat()
    a["roles"] = ";".join(a["roles"])
sign_ins.sort(key=lambda s: s["time"])
for s in sign_ins:
    s["time"] = s["time"].isoformat()

for name, rows in (("people", people), ("accounts", accounts), ("sign_ins", sign_ins)):
    with open(OUT / f"{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
print(f"{len(people)} people, {len(accounts)} accounts, {len(sign_ins)} sign-ins")
