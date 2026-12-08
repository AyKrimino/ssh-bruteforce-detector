from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from main import EventType

# The events that count as a failed login attempt
FAILURE_EVENTS = (EventType.FAILED_EXISTING_USER, EventType.FAILED_INVALID_USER)


class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Alert:
    severity: Severity
    rule: str
    ip: str
    count: int
    start: datetime
    end: datetime
    description: str


class Detector(ABC):
    @abstractmethod
    def detect(self, entries):
        """Take a list of LogEntry and return a list of Alert."""
        pass


class BruteForceDetector(Detector):
    """At least `threshold` failures from one IP inside `window` minutes."""

    def __init__(self, threshold=5, window=10):
        self.threshold = threshold
        self.window = timedelta(minutes=window)

    def detect(self, entries):
        alerts = []
        times_by_ip = {}    # ip -> deque of failure times (the sliding window)
        active = {}         # ip -> alert currently growing

        for e in entries:
            if e.event not in FAILURE_EVENTS or e.ip is None:
                continue

            window = times_by_ip.setdefault(e.ip, deque())
            window.append(e.date_time)

            # Remove the times that are too old (each time is removed only once)
            while e.date_time - window[0] > self.window:
                window.popleft()

            if len(window) >= self.threshold:
                if e.ip in active:
                    # Same attack still going on: update the alert
                    active[e.ip].end = e.date_time
                    active[e.ip].count = max(active[e.ip].count, len(window))
                    if active[e.ip].count >= 3 * self.threshold:
                        active[e.ip].severity = Severity.HIGH
                else:
                    severity = Severity.MEDIUM
                    if len(window) >= 3 * self.threshold:
                        severity = Severity.HIGH
                    alert = Alert(severity, "BruteForce", e.ip, len(window),
                                  window[0], e.date_time,
                                  "Many failed logins in a short time")
                    active[e.ip] = alert
                    alerts.append(alert)
            else:
                active.pop(e.ip, None)

        return alerts


class UserEnumerationDetector(Detector):
    """One IP tries at least `users` different usernames."""

    def __init__(self, users=3):
        self.users = users

    def detect(self, entries):
        names = {}   # ip -> set of usernames
        first = {}
        last = {}

        for e in entries:
            if e.ip is None or e.username is None:
                continue
            if e.event not in FAILURE_EVENTS and e.event != EventType.INVALID_USER:
                continue
            names.setdefault(e.ip, set()).add(e.username)
            first.setdefault(e.ip, e.date_time)
            last[e.ip] = e.date_time

        alerts = []
        for ip, users in names.items():
            if len(users) >= self.users:
                severity = Severity.MEDIUM
                if len(users) >= 2 * self.users:
                    severity = Severity.HIGH
                alerts.append(Alert(severity, "UserEnumeration", ip, len(users),
                                    first[ip], last[ip],
                                    "Same IP tried many different usernames"))
        return alerts


class CompromiseDetector(Detector):
    """A successful login after several failures in the previous window."""

    def __init__(self, window=10, min_failures=3):
        self.window = timedelta(minutes=window)
        self.min_failures = min_failures

    def detect(self, entries):
        alerts = []
        times_by_ip = {}

        for e in entries:
            if e.ip is None:
                continue

            window = times_by_ip.setdefault(e.ip, deque())

            # Remove old failures
            while window and e.date_time - window[0] > self.window:
                window.popleft()

            if e.event in FAILURE_EVENTS:
                window.append(e.date_time)
            elif e.event == EventType.SUCCESSFUL_LOGIN:
                if len(window) >= self.min_failures:
                    alerts.append(Alert(Severity.CRITICAL, "Compromise", e.ip,
                                        len(window) + 1, window[0], e.date_time,
                                        "Successful login after failures (user: "
                                        + str(e.username) + ")"))
        return alerts


class DetectionEngine:
    def __init__(self, detectors):
        self.detectors = detectors

    def run(self, entries):
        all_alerts = []
        for detector in self.detectors:
            all_alerts.extend(detector.detect(entries))

        # Highest severity first, then oldest first
        all_alerts.sort(key=lambda a: (-a.severity.value, a.start))
        return all_alerts
