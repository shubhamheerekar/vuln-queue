from datetime import date

from vuln_queue import priority, rank, score

BASE = {"cvss": "9.8", "epss": "0.05", "known_exploited": "no",
        "exposure": "isolated", "criticality": "low", "found": "2026-01-01"}


def test_exploited_medium_beats_isolated_critical():
    exploited = {**BASE, "cvss": "6.5", "known_exploited": "yes",
                 "exposure": "internet", "criticality": "medium"}
    assert score(exploited) > score(BASE)


def test_score_limits():
    worst = {**BASE, "cvss": "10", "known_exploited": "yes",
             "exposure": "internet", "criticality": "high"}
    assert score(worst) == 100


def test_priority_boundaries():
    assert [priority(x) for x in (60, 59.9, 30, 29.9)] == ["P1", "P2", "P2", "P3"]


def test_overdue_is_after_the_due_date():
    due = date.fromisoformat(rank([BASE], date(2026, 1, 1))[0]["due"])
    assert due == date(2026, 4, 1)
    assert rank([BASE], due)[0]["overdue"] == "no"
    assert rank([BASE], date(2026, 4, 2))[0]["overdue"] == "yes"
