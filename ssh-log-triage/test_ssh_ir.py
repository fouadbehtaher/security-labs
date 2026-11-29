import tempfile, unittest
from ssh_ir import analyze

LOG = """Dec 10 06:00:01 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2
Dec 10 06:00:02 h sshd[1]: Failed password for invalid user  0101 from 10.0.0.1 port 1 ssh2
Dec 10 06:00:03 h sshd[1]: Failed password for invalid user admin from 10.0.0.1 port 1 ssh2
Dec 10 06:00:04 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2
Dec 10 06:00:05 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2
Dec 10 06:00:06 h sshd[2]: Failed password for bob from 10.0.0.2 port 1 ssh2
Dec 10 06:00:07 h sshd[2]: Accepted password for bob from 10.0.0.2 port 1 ssh2
Dec 10 06:00:08 h sshd[3]: Accepted password for amy from 10.0.0.9 port 1 ssh2
not a syslog line
"""


class T(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        self.f.write(LOG); self.f.close()
        self.r = analyze(self.f.name, threshold=5)

    def test_counts(self):
        self.assertEqual(self.r["failed_password_events"], 6)
        self.assertEqual(self.r["flagged_ips"], 1)
        self.assertEqual(self.r["top_attackers"][0]["ip"], "10.0.0.1")
        self.assertEqual(self.r["lines_unparsed"], 1)

    def test_login_after_failures_is_marked(self):
        by_user = {a["user"]: a for a in self.r["successful_logins"]}
        self.assertEqual(by_user["bob"]["ip_had_failures"], 1)
        self.assertFalse(by_user["bob"]["ip_flagged_as_attacker"])
        self.assertEqual(by_user["amy"]["ip_had_failures"], 0)


if __name__ == "__main__":
    unittest.main()
