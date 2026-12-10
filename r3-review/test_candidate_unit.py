"""Static check of the review unit; this does not execute or install it."""
import unittest
from pathlib import Path

HERE=Path(__file__).resolve().parent


def lines(path):
    return [s.strip() for s in path.read_text().splitlines() if s.strip() and not s.lstrip().startswith('#')]


class CandidateUnitTests(unittest.TestCase):
    def test_identity_and_credentials_match_erase_unit(self):
        prod=lines(Path('/etc/systemd/system/vibewb-erase.service'))
        candidate=lines(HERE/'units/vibewb-cold-capture.service')
        for prefix in ('User=','Group=','WorkingDirectory=','LoadCredential=','UMask=','NoNewPrivileges=','PrivateTmp=','ProtectSystem=','ProtectHome=','ReadWritePaths='):
            with self.subTest(prefix=prefix):
                self.assertEqual([x for x in candidate if x.startswith(prefix)], [x for x in prod if x.startswith(prefix)])
        self.assertIn('Restart=no',candidate)
        self.assertIn('Environment=VIBE_JOURNAL_ROLE=read CUSTOMER_FEEDBACK_EXTERNAL_ENABLED=false CUSTOMER_FEEDBACK_LIVE_ENABLED=false',candidate)
        self.assertIn('ExecStart=/opt/vibewb-production-r1/venv/bin/python -I -B /opt/vibewb-production-r1/offline_cold.py capture',candidate)
        self.assertNotIn('[Install]',candidate)


if __name__=='__main__':unittest.main()
