"""Behavior baseline (UEBA): typical login hour per user."""
from collections import defaultdict
from statistics import mean, pstdev

from .schema import to_dt


def build_baseline(events):
    """Return {username: {"n": samples, "mean": hour, "std": hours}} from successful logins.

    Limitation: a plain mean works for business-hours users but not for people who
    work across midnight. Build the baseline from a clean training period in production.
    """
    hours = defaultdict(list)
    for e in events:
        if e["event_type"] == "login_success" and e["username"]:
            t = to_dt(e["timestamp"])
            hours[e["username"]].append(t.hour + t.minute / 60)
    return {u: {"n": len(h), "mean": mean(h), "std": pstdev(h)} for u, h in hours.items()}


def zscore(hour, stats, min_std=1.0):
    """z-score of a login hour; min_std stops tiny deviations from exploding the score."""
    return (hour - stats["mean"]) / max(stats["std"], min_std)
