import hashlib

import matplotlib
matplotlib.use("Agg")          # draw to files, no window needed
import matplotlib.pyplot as plt
import pandas as pd

from detection import FAILURE_EVENTS

FAILURE_NAMES = [e.name for e in FAILURE_EVENTS]


def to_dataframe(entries):
    rows = []
    for e in entries:
        rows.append({"time": e.date_time, "ip": e.ip,
                     "username": e.username, "event": e.event.name})
    return pd.DataFrame(rows)


def failures_only(df):
    return df[df["event"].isin(FAILURE_NAMES)]


def top_ips(df):
    return failures_only(df)["ip"].value_counts().head(10)


def hourly_distribution(df):
    hours = failures_only(df)["time"].dt.hour.value_counts().sort_index()
    return hours.reindex(range(24), fill_value=0)     # show all 24 hours


def top_usernames(df):
    return failures_only(df)["username"].value_counts().head(10)


def invalid_user_percent(df):
    failures = failures_only(df)
    if len(failures) == 0:
        return 0.0
    return (failures["event"] == "FAILED_INVALID_USER").sum() / len(failures) * 100


def plot_top_ips(df, path):
    data = top_ips(df)
    plt.figure(figsize=(8, 5))
    data.plot(kind="barh")
    plt.title("Top 10 IP addresses by failed logins")
    plt.xlabel("Number of failed logins")
    plt.ylabel("Source IP address")
    plt.tight_layout()
    plt.savefig(path)
    plt.close()


def plot_hours(df, path):
    data = hourly_distribution(df)
    plt.figure(figsize=(8, 5))
    data.plot(kind="bar")
    plt.title("Failed logins per hour of the day")
    plt.xlabel("Hour of the day (0-23)")
    plt.ylabel("Number of failed logins")
    plt.tight_layout()
    plt.savefig(path)
    plt.close()


def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(4096)       # read by blocks, never the whole file
            if not block:
                break
            h.update(block)
    return h.hexdigest()
