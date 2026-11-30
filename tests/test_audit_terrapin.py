import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "audit_terrapin.py"
spec = importlib.util.spec_from_file_location("audit_terrapin", SCRIPT)
audit_terrapin = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = audit_terrapin
spec.loader.exec_module(audit_terrapin)

CLIENT = "kex-strict-c-v00@openssh.com"
SERVER = "kex-strict-s-v00@openssh.com"
CHACHA = "chacha20-poly1305@openssh.com"
ETM = "hmac-sha2-256-etm@openssh.com"


def exchange(client, server, c2s, s2c):
    return (
        "debug2: local client KEXINIT proposal\n"
        f"debug2: KEX algorithms: {client}\n"
        "debug2: host key algorithms: ssh-ed25519\n"
        "debug2: peer server KEXINIT proposal\n"
        f"debug2: KEX algorithms: {server}\n"
        "debug1: kex: algorithm: curve25519-sha256\n"
        f"debug1: kex: server->client cipher: {s2c[0]} MAC: {s2c[1]} compression: none\n"
        f"debug1: kex: client->server cipher: {c2s[0]} MAC: {c2s[1]} compression: none\n"
        "debug1: SSH2_MSG_NEWKEYS sent\n"
        "debug1: SSH2_MSG_NEWKEYS received\n"
    )


SAFE = ("aes128-ctr", "hmac-sha2-256")
AEAD = (CHACHA, "<implicit>")
CBC_ETM = ("aes128-cbc", ETM)


class AuditTests(unittest.TestCase):
    def check(self, log, status, expected):
        report, result = audit_terrapin.audit(audit_terrapin.parse_log(io.StringIO(log)))
        self.assertEqual(result, status, report)
        self.assertIn(expected, report)
        return report

    def test_strict_negotiation_and_implicit_mac(self):
        report = self.check(exchange(CLIENT, SERVER, AEAD, AEAD), 0, "Strict kex: active")
        self.assertIn("MAC <implicit>", report)
        self.assertIn("curve25519-sha256", report)

    def test_chacha_on_either_direction_without_strict(self):
        for c2s, s2c in ((AEAD, SAFE), (SAFE, AEAD)):
            with self.subTest(c2s=c2s, s2c=s2c):
                self.check(exchange("curve25519-sha256", SERVER, c2s, s2c),
                           1, "POTENTIALLY VULNERABLE")
        self.check(exchange(CLIENT, "curve25519-sha256", AEAD, SAFE),
                   1, "POTENTIALLY VULNERABLE")
        self.check(exchange(CLIENT + "-other", SERVER, AEAD, SAFE),
                   1, "POTENTIALLY VULNERABLE")

    def test_cbc_etm_and_non_etm(self):
        self.check(exchange("curve25519-sha256", "curve25519-sha256", SAFE, CBC_ETM),
                   1, "POTENTIALLY VULNERABLE")
        self.check(exchange("curve25519-sha256", "curve25519-sha256", SAFE,
                            ("aes128-cbc", "hmac-sha2-256")),
                   0, "no affected cipher/MAC")
        self.check(exchange("curve25519-sha256", "curve25519-sha256", SAFE,
                            ("rijndael-cbc@lysator.liu.se", ETM)),
                   1, "POTENTIALLY VULNERABLE")

    def test_partial_or_missing_logs_are_inconclusive(self):
        self.check("", 2, "INCONCLUSIVE")
        log = exchange(CLIENT, SERVER, AEAD, AEAD)
        self.check(log.replace(f"debug2: KEX algorithms: {SERVER}\n", ""),
                   2, "INCONCLUSIVE")
        self.check(log.replace(
            f"debug1: kex: client->server cipher: {CHACHA} MAC: <implicit> compression: none\n", ""
        ), 2, "INCONCLUSIVE")
        self.check(log.replace("debug1: SSH2_MSG_NEWKEYS received\n", ""),
                   2, "handshake incomplete")
        self.check(exchange("curve25519-sha256", "curve25519-sha256", AEAD, AEAD).replace(
            "debug1: SSH2_MSG_NEWKEYS received\n", ""
        ), 2, "INCONCLUSIVE")
        self.check(exchange("curve25519-sha256", "curve25519-sha256", SAFE,
                            ("aes128-cbc", "<implicit>")),
                   2, "INCONCLUSIVE")

    def test_rekeys_reuse_initial_strict_status_and_check_both_directions(self):
        rekey = exchange("curve25519-sha256", "curve25519-sha256", SAFE, CBC_ETM)
        self.check(exchange(CLIENT, SERVER, SAFE, SAFE) + rekey,
                   0, "Key exchange 2:")
        self.check(exchange("curve25519-sha256", "curve25519-sha256", SAFE, SAFE) + rekey,
                   1, "POTENTIALLY VULNERABLE")
        self.check(exchange(CLIENT, "curve25519-sha256", AEAD, AEAD)
                   + exchange("curve25519-sha256", "curve25519-sha256", SAFE, SAFE),
                   1, "POTENTIALLY VULNERABLE")

    def test_evidence_has_exact_lines_and_distinguishes_missing_proposal(self):
        log = exchange(CLIENT, "curve25519-sha256", AEAD, SAFE)
        report = self.check(log, 1, "server proposal, line 5: debug2: KEX algorithms: curve25519-sha256")
        self.assertIn(f"client proposal, line 2: debug2: KEX algorithms: {CLIENT}", report)
        self.assertIn(f"client->server, line 8: debug1: kex: client->server cipher: {CHACHA}", report)
        self.assertIn("NEWKEYS received, line 10: debug1: SSH2_MSG_NEWKEYS received", report)
        missing = log.replace("debug2: KEX algorithms: curve25519-sha256\n", "")
        report = self.check(missing, 2, "Server strict-kex marker: unknown")
        self.assertNotIn("server proposal, line", report)

    def test_truncated_rekey_not_combined_with_previous_exchange(self):
        log = exchange(CLIENT, SERVER, SAFE, SAFE) + (
            "debug2: local client KEXINIT proposal\n"
            "debug2: KEX algorithms: curve25519-sha256\n"
            "debug1: kex: server->client cipher: aes128-ctr MAC: hmac-sha2-256 compression: none\n"
        )
        self.check(log, 2, "client->server: cipher unknown")
        self.check(exchange(CLIENT, SERVER, SAFE, SAFE)
                   + "debug1: SSH2_MSG_KEXINIT sent\n",
                   2, "Key exchange 2: unknown")

    def test_cli_stdin_and_file(self):
        log = exchange(CLIENT, SERVER, AEAD, AEAD)
        result = subprocess.run([sys.executable, str(SCRIPT)], input=log,
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("COMPLIANT", result.stdout)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ssh.log"
            path.write_text(exchange("curve25519-sha256", SERVER, AEAD, SAFE),
                            encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(path)],
                                    text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("POTENTIALLY VULNERABLE", result.stdout)

    def test_captured_handshakes(self):
        cases = (
            ("ssh-patched-patched.log", 0, "Strict kex: active"),
            ("ssh-patched-legacy.log", 1, "Server strict-kex marker: absent"),
            ("ssh-legacy-patched.log", 1, "Client strict-kex marker: absent"),
            ("ssh-patched-legacy-aes-ctr.log", 0, "cipher aes256-ctr"),
        )
        for name, status, expected in cases:
            with self.subTest(name=name):
                path = Path(__file__).parent / "fixtures" / name
                self.check(path.read_text(encoding="utf-8"), status, expected)


if __name__ == "__main__":
    unittest.main()
