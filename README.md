# IAM Access Review Tool

A Python tool that compares user accounts and sign-ins with a written access policy and flags the ones that need attention.

## Why I built it

When nobody reviews access, people who have left can still sign in, and others keep access their job no longer needs. I built this to practice finding those accounts, ranking them by risk and showing the evidence, so someone can act on the most serious ones first.

## What it checks

| Check | Severity |
| --- | --- |
| People who left but can still sign in | Critical in Production, High elsewhere |
| Accounts unused for more than 35 days | Medium |
| Roles beyond the person's job | High for admin roles, otherwise Medium |
| One person who can enter and approve | High |
| Brute-force attempts | Critical if a sign-in then succeeds, otherwise High |
| Password spray | Critical |

## Results on the sample data

77 accounts and 1,531 sign-ins reviewed. 44 findings: 5 Critical, 14 High and 25 Medium. All of the data is made up.

## Run it

```bash
python3 run_review.py
```

Then open `docs/index.html`. It needs only Python, with nothing else to install.

## What I learned

- **The same problem can carry different risk.** Six people who had left still had working accounts. The three in Production are Critical because unauthorized changes there could affect the business right away.
- **Approved access can still be a problem.** Two of the four people who could both enter and approve transactions had roles the policy allowed for their job, so the policy needs a second look too.
- **A successful sign-in isn't always good news.** One account had 22 failed sign-ins and then a successful one. I would lock it, escalate to security, and verify the user before resetting the password.

## How it was built

I wrote the six checks in `iam_review/rules.py` with a bit of Claude code.