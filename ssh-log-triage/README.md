# SSH auth log triage (incident response lab)

A small script that reads an OpenSSH syslog file and answers three questions: who attacked, how hard,
and did anyone get in. Standard library only, no network access.

```bash
./fetch_data.sh                                   # public Loghub OpenSSH 2k sample, not stored in this repo
python ssh_ir.py OpenSSH_2k.log --json results.json
python -m unittest -q test_ssh_ir                 # 2 tests on a hand-written log with known answers
```

Data: Loghub OpenSSH 2k sample (https://github.com/logpai/loghub), sha256
`1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`. Loghub's license allows research use, so
the file is downloaded, not copied here.

## What it found in the sample (see `results.json`)

- 2,000 lines parsed, 0 unparsed. 520 "Failed password" events, matching `grep -c "Failed password"`.
- 23 source IPs had failures. With a threshold of 5 failures, 10 IPs are flagged and they account for 496 of the 520.
- The top 5 IPs produced 87.7% of all failures.
- Biggest source: 183.62.140.253, 286 failures between 10:54:29 and 11:04:43 on Dec 10 (about 28 a minute), 276 of them against `root`.
- 187.141.143.180 tried 28 different usernames in about 7 minutes (a username-guessing pattern).
- One successful login in the whole sample: user `fztu` from 119.137.62.142 at 09:32:20. That IP had no failed attempts
  in this file and is not one of the flagged IPs. The script reports it for review, it does not call it malicious.

## Limits

- It is a 2,000-line sample from one honeypot-like host, so the numbers describe this file only.
- Syslog lines have no year, so times are month, day and clock only.
- Detection is a plain failure-count threshold. It does not use time windows, geolocation or threat feeds,
  and a slow attacker below the threshold would not be flagged.
- Only password failures and `Accepted` lines are parsed. Key-based logins and other sshd events are ignored.
