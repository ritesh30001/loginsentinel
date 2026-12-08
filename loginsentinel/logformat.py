"""OpenSSH sshd syslog format: render simulated attempts and parse real or simulated logs.

The detectors only ever see parsed log text - never the generator's labels.
Line formats follow the real Loghub OpenSSH sample (data/real/OpenSSH_2k.log).
Timestamps are UTC; syslog has no year, so the parser takes one.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime

HOST = "lab-bastion"


@dataclass
class Attempt:
    """One authentication attempt - the unit everything works on."""
    ts: datetime
    ip: str
    user: str
    outcome: str          # success | fail | invalid_user
    method: str = "password"  # password | publickey
    port: int = 0
    pid: int = 0
    # generator-side ground truth (empty for parsed logs)
    label: str = ""       # normal | noise | hard_negative | attack
    tag: str = ""         # e.g. N1, A2, E3
    attack_id: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ts"] = self.ts.isoformat()
        return d


def _stamp(ts: datetime) -> str:
    return f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')}"


def render(a: Attempt) -> list[str]:
    p = f"{_stamp(a.ts)} {HOST} sshd[{a.pid}]:"
    if a.outcome == "success":
        return [f"{p} Accepted {a.method} for {a.user} from {a.ip} port {a.port} ssh2",
                f"{p} pam_unix(sshd:session): session opened for user {a.user} by (uid=0)"]
    if a.outcome == "invalid_user":
        return [f"{p} Invalid user {a.user} from {a.ip}",
                f"{p} input_userauth_request: invalid user {a.user} [preauth]",
                f"{p} Failed password for invalid user {a.user} from {a.ip} port {a.port} ssh2"]
    if a.method == "publickey":
        return [f"{p} Failed publickey for {a.user} from {a.ip} port {a.port} ssh2"]
    return [f"{p} pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={a.ip}  user={a.user}",
            f"{p} Failed password for {a.user} from {a.ip} port {a.port} ssh2"]


_HEAD = re.compile(r"^(\w{3})\s+(\d+) (\d\d:\d\d:\d\d) \S+ sshd\[(\d+)\]: (.*)$")
_ACC = re.compile(r"^Accepted (\w+) for (\S+) from (\S+) port (\d+)")
_FAIL_INV = re.compile(r"^Failed (\w+) for invalid user (.*?) from (\S+) port (\d+)")
_FAIL = re.compile(r"^Failed (\w+) for (\S+) from (\S+) port (\d+)")
_MESSAGE_REPEAT = re.compile(r"^message repeated (\d+) times: \[ Failed (\w+) for (invalid user )?(\S+) from (\S+) port (\d+)")


def parse_lines(lines, year: int = 2026) -> list[Attempt]:
    """Turn sshd lines into Attempts. Each 'Failed'/'Accepted' line is one attempt."""
    out: list[Attempt] = []
    for raw in lines:
        m = _HEAD.match(raw.rstrip("\n"))
        if not m:
            continue
        mon, day, hms, pid, msg = m.groups()
        ts = datetime.strptime(f"{year} {mon} {int(day)} {hms}", "%Y %b %d %H:%M:%S")
        if (a := _ACC.match(msg)):
            out.append(Attempt(ts, a.group(3), a.group(2), "success", a.group(1), int(a.group(4)), int(pid)))
        elif (a := _FAIL_INV.match(msg)):
            out.append(Attempt(ts, a.group(3), a.group(2).strip() or "<blank>", "invalid_user", a.group(1), int(a.group(4)), int(pid)))
        elif (a := _FAIL.match(msg)):
            out.append(Attempt(ts, a.group(3), a.group(2), "fail", a.group(1), int(a.group(4)), int(pid)))
        elif (a := _MESSAGE_REPEAT.match(msg)):
            n, method, inv, user, ip, port = a.groups()
            for _ in range(int(n)):
                out.append(Attempt(ts, ip, user, "invalid_user" if inv else "fail", method, int(port), int(pid)))
    return out


def parse_file(path, year: int = 2026) -> list[Attempt]:
    with open(path, errors="replace") as fh:
        return parse_lines(fh, year)
