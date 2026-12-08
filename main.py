from pathlib import Path
import re
from dataclasses import dataclass
from enum import Enum
from datetime import datetime

YEAR = 2024  # logs without date. 2024 fallback

class EventType(Enum):
    FAILED_EXISTING_USER = "Failed password - Existing user"
    FAILED_INVALID_USER = "Failed password - Invalid user"
    SUCCESSFUL_LOGIN = "Successful login"
    INVALID_USER = "Invalid user"
    AUTHENTICATION_FAILURE = "Authentication failure"
    OTHER = "Other"

@dataclass(frozen=True)
class LogEntry:
    date_time: datetime
    ip: str
    username: str
    event: EventType

class LogParser:

    def __init__(self, file):
        self.file = file
        self.lines_read = 0
        self.lines_recognized = 0
        self.lines_ignored = 0

    def read_generator(self):
        with open(self.file) as f:
            for line in f:
                yield line

    def parse_line(self, line):

        # Extract date and time
        date_match = re.search(r'^(\w+\s+\d+\s+\d+:\d+:\d+)', line)

        date_time = None
        if date_match:
            date_time = datetime.strptime(str(YEAR) + " " + date_match.group(1), "%Y %b %d %H:%M:%S")

        # Extract IP address
        ip = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', line)

        username = None
        event = EventType.OTHER

        # Failed password for invalid user
        match = re.search(
            r'Failed password for invalid user (\w+) from (\d{1,3}(?:\.\d{1,3}){3})',
            line
        )

        if match:
            username = match.group(1)
            event = EventType.FAILED_INVALID_USER

        # Failed password for existing user
        elif re.search(r'Failed password for (\w+) from', line):
            match = re.search(r'Failed password for (\w+) from', line)
            username = match.group(1)
            event = EventType.FAILED_EXISTING_USER

        # Successful login
        elif re.search(r'Accepted password for (\w+) from', line):
            match = re.search(r'Accepted password for (\w+) from', line)
            username = match.group(1)
            event = EventType.SUCCESSFUL_LOGIN

        # Invalid user
        elif re.search(r'Invalid user (\w+) from', line):
            match = re.search(r'Invalid user (\w+) from', line)
            username = match.group(1)
            event = EventType.INVALID_USER

        # Authentication failure
        elif "authentication failure" in line:
            match = re.search(r'user=(\w+)', line)

            if match:
                username = match.group(1)

            event = EventType.AUTHENTICATION_FAILURE

        return LogEntry(
            date_time=date_time,
            ip=ip.group(1) if ip else None,
            username=username,
            event=event
        )

    def parse(self):
        for line in self.read_generator():

            self.lines_read += 1

            try:
                entry = self.parse_line(line)

                if entry.event == EventType.OTHER:
                    self.lines_ignored += 1
                    continue

                self.lines_recognized += 1
                yield entry

            except (ValueError, AttributeError):
                self.lines_ignored += 1
                continue

    def show_statistics(self):
        print("\n--- Parsing Statistics ---")
        print("Lines read:", self.lines_read)
        print("Lines recognized:", self.lines_recognized)
        print("Lines ignored:", self.lines_ignored)


def main():
    file_path = Path("OpenSSH_2k.log")
    parser = LogParser(file_path)
    for entry in parser.parse():
        print(entry)

    parser.show_statistics()


if __name__ == "__main__":
    main()
