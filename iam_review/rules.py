"""The six checks. Each one is a plain function that returns a list of findings.

Accounts:  separated users, inactive accounts, extra roles, separation of duties
Sign-ins:  brute force, password spray
"""
from collections import defaultdict
from datetime import timedelta

SEVERITIES = ["Critical", "High", "Medium"]

CHECKS = {
    "separated": {"name": "Separated user still enabled", "control": "AC-2, PS-4",
                  "why": "Someone who has left should not be able to sign in."},
    "inactive": {"name": "Inactive account", "control": "AC-2(3)",
                 "why": "Unused accounts are easy to take over because nobody notices."},
    "extra_role": {"name": "Role beyond the job", "control": "AC-6",
                   "why": "Least privilege: people get only the access their job needs."},
    "duties": {"name": "Can enter and approve", "control": "AC-5",
               "why": "Separation of duties: one person should not control a whole transaction."},
    "brute_force": {"name": "Brute-force attempt", "control": "AC-7, SI-4",
                    "why": "Many wrong passwords against one account in a short time."},
    "spray": {"name": "Password spray", "control": "AC-7, SI-4",
              "why": "One source trying a few passwords against many accounts."},
}


def finding(check, severity, account, action, evidence, events=()):
    return {"check": check, "severity": severity, "account": account["account"],
            "person_id": account["person_id"], "environment": account["environment"],
            "action": action, "evidence": evidence, "events": list(events)}


# ---------- Account lifecycle ----------

def check_separated(accounts, people):
    """Stage 1. Find enabled accounts whose owner has left.

    Critical in Production, High anywhere else. Action: Disable account.
    """
    out = []
    for a in accounts:
        left = people[a["person_id"]]["separated_on"]
        if a["enabled"] and left:
            severity = "Critical" if a["environment"] == "Production" else "High"
            evidence = f"Left on {left}. The account is still enabled."
            out.append(finding("separated", severity, a, "Disable account", evidence))
    return out


def check_inactive(accounts, people, policy, as_of):
    """Stage 2. Find enabled accounts not used for more than policy["inactive_days"] days.

    If an account was never used, count from the day it was created.
    Skip people who have left: stage 1 already reports them. Medium. Action: Disable account.
    """
    out = []
    for a in accounts:
        if not a["enabled"] or people[a["person_id"]]["separated_on"]:
            continue
        last_used = a["last_sign_in"] or a["created"]
        days = (as_of - last_used).days
        if days > policy["inactive_days"]:
            start = "Last used" if a["last_sign_in"] else "Never used. Created"
            evidence = f"{start} {last_used}, {days} days ago."
            out.append(finding("inactive", "Medium", a, "Disable account", evidence))
    return out


# ---------- Access ----------

def check_extra_roles(accounts, people, policy):
    """Stage 3. Find enabled accounts with a role that policy["roles_by_job"] does not allow.

    High if the extra role is in policy["admin_roles"], otherwise Medium. Action: Remove access.
    """

    out = []
    for a in accounts:
        if not a["enabled"]:
            continue
        job = people[a["person_id"]]["job"]
        allowed = policy["roles_by_job"][job]
        for role in a["roles"]:
            if role not in allowed:
                severity = "High" if role in policy["admin_roles"] else "Medium"
                evidence = f"{role} is not approved for a {job}."
                out.append(finding("extra_role", severity, a, "Remove access", evidence))
    return out


def check_duties(accounts, policy):
    """Stage 4. Find enabled accounts holding both roles in any policy["conflicting_roles"] pair.

    High. Action: Remove access.
    """
    out = []
    for a in accounts:
        if not a["enabled"]:
            continue
        for enter, approve in policy["conflicting_roles"]:
            if enter in a["roles"] and approve in a["roles"]:
                evidence = f"Holds both {enter} and {approve}."
                out.append(finding("duties", "High", a, "Remove access", evidence))
    return out


# ---------- Sign-ins ----------

def busiest_window(events, minutes, measure):
    """Slide a time window over the events and return the one that scores highest."""
    best, start = [], 0
    for end in range(len(events)):
        while events[end]["time"] - events[start]["time"] > timedelta(minutes=minutes):
            start += 1
        window = events[start:end + 1]
        if measure(window) > measure(best):
            best = window
    return best


def check_brute_force(accounts, sign_ins, policy):
    """Stage 5. Find accounts with many failed sign-ins in a short time.

    Use busiest_window(failed_events, minutes, len).
    High, or Critical if a sign-in then succeeds. Action: Escalate.
    """
    out = []
    rule = policy["brute_force"]
    for a in accounts:
        mine = [s for s in sign_ins if s["account"] == a["account"]]
        failed = [s for s in mine if s["result"] == "failure"]
        burst = busiest_window(failed, rule["window_minutes"], len)
        if len(burst) < rule["failures"]:
            continue
        end = burst[-1]["time"]
        limit = end + timedelta(minutes=rule["success_within_minutes"])
        got_in = [s for s in mine if s["result"] == "success" and end <= s["time"] <= limit]
        severity = "Critical" if got_in else "High"
        evidence = f"{len(burst)} failed sign-ins within {rule['window_minutes']} minutes."
        if got_in:
            evidence += " Then a successful sign-in."
        out.append(finding("brute_force", severity, a, "Escalate", evidence, burst + got_in[:1]))
    return out


def check_spray(accounts, sign_ins, policy):
    """Stage 6. Find one source_ip that failed on many different accounts in a short time.

    Count different accounts, not attempts. Critical. Action: Escalate.
    There is no single account, so pass finding() this in its place:
    {"account": ip, "person_id": "", "environment": "All"}
    """
    out = []
    rule = policy["password_spray"]
    by_ip = defaultdict(list)
    for s in sign_ins:
        if s["result"] == "failure":
            by_ip[s["source_ip"]].append(s)
    for ip, failed in by_ip.items():
        burst = busiest_window(failed, rule["window_minutes"], count_accounts)
        total = count_accounts(burst)
        if total >= rule["accounts"]:
            source = {"account": ip, "person_id": "", "environment": "All"}
            evidence = f"Failed on {total} different accounts within {rule['window_minutes']} minutes."
            out.append(finding("spray", "Critical", source, "Escalate", evidence, burst))
    return out


def count_accounts(events):
    """Count the different accounts in a list of sign-ins."""
    return len({e["account"] for e in events})


def review(policy, people, accounts, sign_ins, as_of):
    """Run every check, put the most serious findings first, and number them."""
    findings = (check_separated(accounts, people)
                + check_inactive(accounts, people, policy, as_of)
                + check_extra_roles(accounts, people, policy)
                + check_duties(accounts, policy)
                + check_brute_force(accounts, sign_ins, policy)
                + check_spray(accounts, sign_ins, policy))
    order = list(CHECKS)
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), order.index(f["check"]), f["account"]))
    for n, f in enumerate(findings, 1):
        f["id"] = f"F-{n:03d}"
    return findings

