"""核对本地邮件演练证书的基本能力。"""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from generate_mail_keys import openssl, prepare


class MailMaterialTest(unittest.TestCase):
    def test_certificate_purpose_and_recipient_separation(self):
        with TemporaryDirectory() as temp:
            base = Path(temp)
            keys = base / "keys"
            prepare(keys)
            openssl("verify", "-purpose", "smimeencrypt", "-CAfile",
                    keys / "root.pem", keys / "lead-old.pem", keys / "agent.pem")
            original = base / "sample.txt"
            original.write_text("校准邮件演练", encoding="utf-8")
            envelope = base / "mail.cms"
            openssl("cms", "-encrypt", "-binary", "-aes256", "-in", original, "-out", envelope,
                    keys / "lead-old.pem")
            visible = openssl("cms", "-decrypt", "-binary", "-in", envelope,
                              "-recip", keys / "lead-old.pem", "-inkey", keys / "lead-old.key")
            self.assertEqual(visible.stdout, original.read_bytes())
            with self.assertRaises(subprocess.CalledProcessError):
                openssl("cms", "-decrypt", "-binary", "-in", envelope,
                        "-recip", keys / "agent.pem", "-inkey", keys / "agent.key")
