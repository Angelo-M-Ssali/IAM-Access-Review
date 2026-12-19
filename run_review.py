"""Run the access review:  python run_review.py"""
import argparse
from collections import Counter
from datetime import date
from pathlib import Path

from iam_review.loader import load
from iam_review.report import write_csv, write_dashboard
from iam_review.rules import CHECKS, SEVERITIES, review


def main():
    p = argparse.ArgumentParser(description="Review user accounts and sign-ins against policy.")
    p.add_argument("--data", default="data", help="folder with the input files")
    p.add_argument("--out", default="docs", help="folder for the results")
    p.add_argument("--as-of", default="2026-12-18", type=date.fromisoformat,
                   help="review date, YYYY-MM-DD (the default matches the sample data)")
    args = p.parse_args()

    policy, people, accounts, sign_ins = load(args.data)
    findings = review(policy, people, accounts, sign_ins, args.as_of)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(findings, out / "findings.csv")
    write_dashboard(findings, people, accounts, sign_ins, args.as_of, out / "index.html")

    print(f"Reviewed {len(accounts)} accounts and {len(sign_ins):,} sign-ins as of {args.as_of}")
    print(f"{len(findings)} findings")
    severity, check = Counter(f["severity"] for f in findings), Counter(f["check"] for f in findings)
    for s in SEVERITIES:
        print(f"  {s:<9}{severity[s]:>3}")
    for c, info in CHECKS.items():
        print(f"  {info['name']:<30}{check[c]:>3}")
    print(f"Open {out / 'index.html'} in a browser to review them.")


if __name__ == "__main__":
    main()
