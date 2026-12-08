from datetime import datetime, timedelta

from main import LogEntry, EventType
from detection import (BruteForceDetector, UserEnumerationDetector,
                       CompromiseDetector, DetectionEngine, Severity)


def make(minute, ip="1.1.1.1", user="root", event=EventType.FAILED_EXISTING_USER):
    time = datetime(2024, 12, 10, 10, 0, 0) + timedelta(minutes=minute)
    return LogEntry(time, ip, user, event)


# ---------- BruteForceDetector ----------
def test_bruteforce_positive():
    entries = [make(m) for m in range(5)]
    alerts = BruteForceDetector(threshold=5, window=10).detect(entries)
    assert len(alerts) == 1
    assert alerts[0].ip == "1.1.1.1"


def test_bruteforce_negative_spread_in_time():
    entries = [make(m * 20) for m in range(5)]    # one failure every 20 min
    assert BruteForceDetector(threshold=5, window=10).detect(entries) == []


def test_bruteforce_just_below_threshold():
    entries = [make(m) for m in range(4)]         # 4 < 5
    assert BruteForceDetector(threshold=5, window=10).detect(entries) == []


# ---------- UserEnumerationDetector ----------
def test_enumeration_positive():
    entries = [make(0, user="a"), make(1, user="b"), make(2, user="c")]
    assert len(UserEnumerationDetector(users=3).detect(entries)) == 1


def test_enumeration_negative_same_user():
    entries = [make(m, user="a") for m in range(5)]
    assert UserEnumerationDetector(users=3).detect(entries) == []


def test_enumeration_just_below_threshold():
    entries = [make(0, user="a"), make(1, user="b")]
    assert UserEnumerationDetector(users=3).detect(entries) == []


# ---------- CompromiseDetector ----------
def test_compromise_positive():
    entries = [make(0), make(1), make(2), make(3, event=EventType.SUCCESSFUL_LOGIN)]
    alerts = CompromiseDetector(window=10, min_failures=3).detect(entries)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL


def test_compromise_negative_success_only():
    entries = [make(0, event=EventType.SUCCESSFUL_LOGIN)]
    assert CompromiseDetector().detect(entries) == []


def test_compromise_failures_too_old():
    entries = [make(0), make(1), make(2), make(60, event=EventType.SUCCESSFUL_LOGIN)]
    assert CompromiseDetector(window=10, min_failures=3).detect(entries) == []


# ---------- Engine ----------
def test_engine_sorting():
    entries = [make(m, user="u" + str(m)) for m in range(5)]
    entries.append(make(6, event=EventType.SUCCESSFUL_LOGIN))
    engine = DetectionEngine([BruteForceDetector(5, 10),
                              UserEnumerationDetector(3),
                              CompromiseDetector(10, 3)])
    alerts = engine.run(entries)
    assert alerts[0].severity == Severity.CRITICAL   # most severe first
