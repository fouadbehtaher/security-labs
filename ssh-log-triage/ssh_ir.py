"""SSH auth log triage: who attacked, how hard, and did anyone get in.

Usage: python ssh_ir.py auth.log [--threshold 5] [--json out.json]
Reads an OpenSSH syslog file, no network access. Year is not in syslog lines, so times are
month/day/clock only.
"""
import argparse, collections, json, re, sys

LINE = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8})\s+\S+\s+sshd\[(\d+)\]:\s+(.*)$")
FAILED = re.compile(r"Failed password for (?:invalid user\s+)?(\S+) from ([\d.]+)")
INVALID = re.compile(r"Invalid user (\S*) from ([\d.]+)")
ACCEPT = re.compile(r"Accepted (\w+) for (\S+) from ([\d.]+)")


def analyze(path, threshold=5):
    fails = collections.defaultdict(list)       # ip -> [(time, user)]
    invalid_users = collections.defaultdict(set)
    accepts, parsed, unparsed = [], 0, 0
    with open(path, errors="replace") as f:
        for raw in f:
            m = LINE.match(raw.rstrip("\n"))
            if not m:
                unparsed += 1
                continue
            parsed += 1
            ts, _pid, msg = m.groups()
            if (x := FAILED.search(msg)):
                fails[x.group(2)].append((ts, x.group(1)))
            elif (x := INVALID.search(msg)):
                invalid_users[x.group(2)].add(x.group(1))
            elif (x := ACCEPT.search(msg)):
                accepts.append(dict(time=ts, method=x.group(1), user=x.group(2), ip=x.group(3)))
    attackers = []
    for ip, ev in fails.items():
        users = collections.Counter(u for _, u in ev)
        attackers.append(dict(ip=ip, failures=len(ev), distinct_users=len(users), first=ev[0][0], last=ev[-1][0],
                              top_users=users.most_common(3)))
    attackers.sort(key=lambda a: -a["failures"])
    flagged = [a for a in attackers if a["failures"] >= threshold]
    flagged_ips = {a["ip"] for a in flagged}
    for a in accepts:
        a["ip_had_failures"] = len(fails.get(a["ip"], []))
        a["ip_flagged_as_attacker"] = a["ip"] in flagged_ips
    total_fail = sum(a["failures"] for a in attackers)
    return dict(lines_parsed=parsed, lines_unparsed=unparsed, threshold=threshold,
                failed_password_events=total_fail, source_ips_with_failures=len(attackers),
                flagged_ips=len(flagged), failures_from_flagged_ips=sum(a["failures"] for a in flagged),
                share_of_failures_from_top5_ips=round(sum(a["failures"] for a in attackers[:5]) / total_fail, 4) if total_fail else 0,
                top_attackers=attackers[:10], successful_logins=accepts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log"); ap.add_argument("--threshold", type=int, default=5); ap.add_argument("--json")
    a = ap.parse_args()
    r = analyze(a.log, a.threshold)
    print(json.dumps(r, indent=2))
    if a.json:
        open(a.json, "w").write(json.dumps(r, indent=2) + "\n")


if __name__ == "__main__":
    main()
