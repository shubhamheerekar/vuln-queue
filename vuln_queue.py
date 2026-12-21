"""Rank vulnerability findings by what to fix first, not by CVSS alone."""
import argparse
import csv
from datetime import date, timedelta

EXPOSURE = {"internet": 1.0, "internal": 0.6, "isolated": 0.3}
CRITICALITY = {"high": 1.0, "medium": 0.7, "low": 0.4}
FIX_DAYS = {"P1": 7, "P2": 30, "P3": 90}


def score(row):
    """0-100. Severity and likelihood set the base; the asset scales it."""
    severity = float(row["cvss"]) / 10
    likelihood = 1.0 if row["known_exploited"].lower() == "yes" else float(row["epss"])
    base = 0.5 * severity + 0.5 * likelihood
    asset = (EXPOSURE[row["exposure"]] + CRITICALITY[row["criticality"]]) / 2
    return round(100 * base * asset, 1)


def priority(points):
    return "P1" if points >= 60 else "P2" if points >= 30 else "P3"


def rank(rows, today):
    out = []
    for row in rows:
        points = score(row)
        p = priority(points)
        due = date.fromisoformat(row["found"]) + timedelta(days=FIX_DAYS[p])
        out.append({**row, "score": points, "priority": p, "due": due.isoformat(),
                    "overdue": "yes" if due < today else "no"})
    return sorted(out, key=lambda r: -r["score"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("findings")
    p.add_argument("--today", type=date.fromisoformat, default=date.today())
    p.add_argument("--out", help="also write the ranked list to this CSV")
    a = p.parse_args()
    with open(a.findings, newline="", encoding="utf-8") as f:
        ranked = rank(csv.DictReader(f), a.today)
    print(f"{'':3} {'score':>5}  {'cvss':>4}  {'host':<12} {'finding':<34} due")
    for r in ranked:
        late = "  OVERDUE" if r["overdue"] == "yes" else ""
        print(f"{r['priority']:3} {r['score']:5}  {r['cvss']:>4}  {r['host']:<12} "
              f"{r['finding']:<34} {r['due']}{late}")
    if a.out and ranked:
        with open(a.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=ranked[0])
            w.writeheader()
            w.writerows(ranked)


if __name__ == "__main__":
    main()
