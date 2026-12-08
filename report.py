import argparse
from datetime import datetime
from pathlib import Path
from main import LogParser, YEAR

from main import LogParser
from detection import (BruteForceDetector, UserEnumerationDetector,
                       CompromiseDetector, DetectionEngine, Severity)
from analysis import (to_dataframe, top_ips, top_usernames, invalid_user_percent,
                      plot_top_ips, plot_hours, sha256_of_file)


def positive_int(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def get_args():
    p = argparse.ArgumentParser(description="SSH brute force detector")
    p.add_argument("--file", default="OpenSSH_2k.log", help="log file to analyze")
    p.add_argument("--threshold", type=positive_int, default=5,
                   help="N: failed logins that trigger brute force (default 5)")
    p.add_argument("--window", type=positive_int, default=10,
                   help="T: sliding window in minutes (default 10)")
    p.add_argument("--users", type=positive_int, default=3,
                   help="K: distinct usernames that trigger enumeration (default 3)")
    p.add_argument("--output", default="output", help="folder for report and images")
    return p.parse_args()


def write_report(path, args, parser, df, alerts, file_hash):
    lines = []
    lines.append("# SSH Brute Force Analysis Report\n")

    lines.append("## 1. Summary\n")
    lines.append("- Analysis date: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    lines.append("- Analyzed file: " + str(args.file))
    lines.append("- SHA-256: `" + file_hash + "`")
    lines.append("- Year assumed (logs have no year): " + str(YEAR))
    lines.append("- Lines read: " + str(parser.lines_read))
    lines.append("- Lines recognized: " + str(parser.lines_recognized))
    lines.append("- Lines ignored: " + str(parser.lines_ignored))
    lines.append("- Invalid-user failures: " + format(invalid_user_percent(df), ".1f") + " %")
    lines.append("- Number of alerts: " + str(len(alerts)))
    lines.append("- Thresholds: N=" + str(args.threshold) + ", T=" + str(args.window)
                 + " min, K=" + str(args.users) + "\n")

    lines.append("## 2. Alerts by severity\n")
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        selected = [a for a in alerts if a.severity == severity]
        lines.append("### " + severity.name + " (" + str(len(selected)) + ")\n")
        for a in selected:
            lines.append("- **" + a.rule + "** | " + a.ip + " | " + str(a.count)
                         + " events | " + str(a.start) + " -> " + str(a.end)
                         + " | " + a.description)
        lines.append("")

    lines.append("## 3. Statistics\n")
    lines.append("### Top 10 IP addresses\n")
    for ip, n in top_ips(df).items():
        lines.append("- " + str(ip) + ": " + str(n))
    lines.append("\n### Most targeted usernames\n")
    for name, n in top_usernames(df).items():
        lines.append("- " + str(name) + ": " + str(n))

    lines.append("\n## 4. Charts\n")
    lines.append("![Top IPs](top_ips.png)\n")
    lines.append("![Hourly distribution](hours.png)\n")

    lines.append("## 5. Recommendations\n")
    lines.append("1. **Use SSH key authentication and disable passwords.** "
                 "Brute force only works on passwords. With keys only "
                 "(`PasswordAuthentication no`), guessing becomes useless.")
    lines.append("2. **Disable root login** (`PermitRootLogin no`). "
                 "`root` is among the most targeted usernames, so attackers "
                 "already know the account exists.")
    lines.append("3. **Block repeated offenders automatically** (fail2ban or firewall rules). "
                 "The same IPs try hundreds of times; blocking them after a few failures "
                 "stops the attack early and reduces log noise.")

    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    args = get_args()

    log_file = Path(args.file)
    if not log_file.is_file():
        print("Error: file not found:", log_file)
        return

    output = Path(args.output)
    output.mkdir(exist_ok=True)

    # Step 1: parse
    parser = LogParser(log_file)
    entries = list(parser.parse())
    parser.show_statistics()
    if not entries:
        print("No recognized entries, nothing to analyze.")
        return

    # Step 2: detect
    engine = DetectionEngine([
        BruteForceDetector(args.threshold, args.window),
        UserEnumerationDetector(args.users),
        CompromiseDetector(args.window),
    ])
    alerts = engine.run(entries)
    print("\n--- Alerts:", len(alerts), "---")
    for a in alerts[:20]:
        print(a.severity.name, a.rule, a.ip, a.count, a.start)

    # Step 3: analysis, charts, hash, report
    df = to_dataframe(entries)
    plot_top_ips(df, output / "top_ips.png")
    plot_hours(df, output / "hours.png")
    file_hash = sha256_of_file(log_file)
    write_report(output / "report.md", args, parser, df, alerts, file_hash)
    print("\nReport written to", output / "report.md")


if __name__ == "__main__":
    main()
