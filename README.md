# vuln-queue

A CVSS 9.8 on an isolated lab machine can usually wait. A 6.5 that attackers are
already using on a public mail server can't. This script ranks scan findings with that in mind.

## How the score works

```text
base  = half CVSS severity + half likelihood of exploitation
asset = average of exposure and business criticality
score = base x asset, out of 100
```

Likelihood is the EPSS score, or 1.0 when the finding is marked as known to be exploited.

| Priority | Score | Fix within |
|---|---|---|
| P1 | 60 or more | 7 days |
| P2 | 30 to 59.9 | 30 days |
| P3 | under 30 | 90 days |

The weights and deadlines are my own starting point, not a standard. They sit at the top of
`vuln_queue.py` so a team can change them.

## Run it

Needs Python 3.9 or later and nothing else.

```bash
python vuln_queue.py sample/findings.csv --today 2026-12-21
python vuln_queue.py sample/findings.csv --out ranked.csv
```

Sample output:

```text
    score  cvss  host         finding                            due
P1   94.0   8.8  vpn-01       VPN gateway remote code execution  2026-12-17  OVERDUE
P1   70.1   6.5  mail-01      Mail server spoofing flaw          2026-12-19  OVERDUE
P2   58.5   7.5  web-01       Outdated web framework             2026-12-31
P2   40.4   9.8  db-02        Database privilege escalation      2026-12-02  OVERDUE
P3   22.9   5.3  web-02       Weak TLS settings                  2027-03-05
P3   20.5   6.1  hr-app       Stored cross-site scripting        2026-11-13  OVERDUE
P3   20.5   7.2  print-03     Default printer password           2027-02-23
P3   18.0   9.8  lab-07       Remote code execution in test tool 2027-01-18
```

## Limits

- It reads its own CSV layout, so a Nessus or Qualys export needs its columns renamed first.
- Exposure and criticality have to be filled in by someone who knows the systems.

The sample findings and hosts are made up.

## Tests

```bash
pip install pytest
python -m pytest
```
