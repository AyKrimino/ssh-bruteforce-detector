import pytest

from main import LogParser, EventType


# Create a parser without needing a real log file
@pytest.fixture
def parser(tmp_path):
    file = tmp_path / "test.log"
    return LogParser(file)


# 1. Test failed password for an existing user
def test_failed_existing_user(parser):
    line = "Dec 10 11:04:32 LabSZ sshd[25523]: Failed password for root from 183.62.140.253 port 34100 ssh2"

    entry = parser.parse_line(line)

    assert entry.username == "root"
    assert entry.ip == "183.62.140.253"
    assert entry.event == EventType.FAILED_EXISTING_USER


# 2. Test failed password for an invalid user
def test_failed_invalid_user(parser):
    line = "Dec 10 11:04:32 LabSZ sshd[25521]: Failed password for invalid user cisco from 103.99.0.122 port 50890 ssh2"

    entry = parser.parse_line(line)

    assert entry.username == "cisco"
    assert entry.ip == "103.99.0.122"
    assert entry.event == EventType.FAILED_INVALID_USER


# 3. Test successful login
def test_successful_login(parser):
    line = "Dec 10 11:04:32 LabSZ sshd[25523]: Accepted password for root from 183.62.140.253 port 34100 ssh2"

    entry = parser.parse_line(line)

    assert entry.username == "root"
    assert entry.event == EventType.SUCCESSFUL_LOGIN


# 4. Test invalid user
def test_invalid_user(parser):
    line = "Dec 10 11:04:34 LabSZ sshd[25527]: Invalid user test from 103.99.0.122"

    entry = parser.parse_line(line)

    assert entry.username == "test"
    assert entry.event == EventType.INVALID_USER


# 5. Test authentication failure
def test_authentication_failure(parser):
    line = "Dec 10 11:04:32 LabSZ sshd[25525]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=183.62.140.253 user=root"

    entry = parser.parse_line(line)

    assert entry.username == "root"
    assert entry.event == EventType.AUTHENTICATION_FAILURE


# 6. Test other event
def test_other_event(parser):
    line = "Dec 10 11:04:32 LabSZ sshd[25523]: Received disconnect from 183.62.140.253: 11: Bye Bye [preauth]"

    entry = parser.parse_line(line)

    assert entry.event == EventType.OTHER


# 7. Test malformed line
def test_malformed_line(parser):
    file = parser.file

    with open(file, "w") as f:
        f.write("This is a malformed log line\n")

    entries = list(parser.parse())

    assert len(entries) == 0
    assert parser.lines_read == 1
    assert parser.lines_ignored == 1


# 8. Test counters
def test_counters(parser):
    file = parser.file

    with open(file, "w") as f:
        f.write("Dec 10 11:04:32 LabSZ sshd[25523]: Failed password for root from 183.62.140.253 port 34100 ssh2\n")
        f.write("Dec 10 11:04:34 LabSZ sshd[25527]: Invalid user test from 103.99.0.122\n")
        f.write("This is a malformed log line\n")

    entries = list(parser.parse())

    assert len(entries) == 2
    assert parser.lines_read == 3
    assert parser.lines_recognized == 2
    assert parser.lines_ignored == 1
