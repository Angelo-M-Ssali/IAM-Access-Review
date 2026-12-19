import sys
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from iam_review import rules  # noqa: E402
from iam_review.loader import load  # noqa: E402

POLICY = load(ROOT / "data")[0]
TODAY = date(2026, 12, 18)


def person(job="Depot Operator", left=None):
    return {"P1": {"name": "Test Person", "job": job, "separated_on": left}}


def account(**changes):
    return {"account": "a", "person_id": "P1", "environment": "Production", "enabled": True,
            "roles": ["Viewer"], "created": date(2025, 1, 1), "last_sign_in": TODAY, **changes}


def failures(count, gap_seconds, account="a", ip="1.1.1.1"):
    t = datetime(2026, 12, 1, 9)
    return [{"time": t + timedelta(seconds=gap_seconds * i), "account": account, "source_ip": ip,
             "result": "failure"} for i in range(count)]


def test_separated_user_is_critical_only_in_production():
    people = person(left=date(2026, 12, 1))
    assert rules.check_separated([account()], people)[0]["severity"] == "Critical"
    assert rules.check_separated([account(environment="Test")], people)[0]["severity"] == "High"


def test_disabled_or_current_users_are_not_reported_as_separated():
    assert not rules.check_separated([account(enabled=False)], person(left=date(2026, 12, 1)))
    assert not rules.check_separated([account()], person())


def test_inactive_means_more_than_35_days():
    at_limit = account(last_sign_in=TODAY - timedelta(days=35))
    over = account(last_sign_in=TODAY - timedelta(days=36))
    assert not rules.check_inactive([at_limit], person(), POLICY, TODAY)
    assert len(rules.check_inactive([over], person(), POLICY, TODAY)) == 1


def test_never_used_account_counts_from_creation():
    old = account(last_sign_in=None)
    new = account(last_sign_in=None, created=TODAY - timedelta(days=5))
    assert "Never used" in rules.check_inactive([old], person(), POLICY, TODAY)[0]["evidence"]
    assert not rules.check_inactive([new], person(), POLICY, TODAY)


def test_extra_admin_role_is_high_and_other_extra_role_is_medium():
    admin = account(roles=["Viewer", "System Admin"])
    other = account(roles=["Viewer", "Report Builder"])
    assert rules.check_extra_roles([admin], person(), POLICY)[0]["severity"] == "High"
    assert rules.check_extra_roles([other], person(), POLICY)[0]["severity"] == "Medium"
    assert not rules.check_extra_roles([account()], person(), POLICY)


def test_enter_and_approve_conflict():
    both = account(roles=["Transaction Entry", "Transaction Approver"])
    assert len(rules.check_duties([both], POLICY)) == 1
    assert not rules.check_duties([account(roles=["Transaction Entry"])], POLICY)


def test_brute_force_needs_ten_failures_close_together():
    assert not rules.check_brute_force([account()], failures(9, 30), POLICY)
    assert not rules.check_brute_force([account()], failures(10, 600), POLICY)
    assert rules.check_brute_force([account()], failures(10, 30), POLICY)[0]["severity"] == "High"


def test_brute_force_followed_by_success_is_critical():
    events = failures(10, 30)
    events.append({**events[-1], "time": events[-1]["time"] + timedelta(minutes=2), "result": "success"})
    assert rules.check_brute_force([account()], events, POLICY)[0]["severity"] == "Critical"


def test_spray_counts_different_accounts_not_attempts():
    many = [failures(1, 1, account=f"user{i}")[0] for i in range(10)]
    assert len(rules.check_spray([], many, POLICY)) == 1
    assert not rules.check_spray([], failures(30, 5), POLICY)


def test_sample_data_totals():
    policy, people, accounts, sign_ins = load(ROOT / "data")
    found = rules.review(policy, people, accounts, sign_ins, TODAY)
    assert (len(accounts), len(sign_ins), len(found)) == (77, 1531, 44)
    assert Counter(f["severity"] for f in found) == {"Critical": 5, "High": 14, "Medium": 25}
