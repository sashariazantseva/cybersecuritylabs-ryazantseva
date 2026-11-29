"""Тести ЛР5:  python -m unittest -v test_mailcrypt.py"""
import base64
import os
import shutil
import subprocess
import tempfile
import unittest

import mailcrypt as M


class TestAES(unittest.TestCase):
    def test_fips197_vector(self):
        # офіційний тестовий вектор AES-256 з FIPS-197 (додаток C.3)
        key = bytes(range(32))
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = M.encrypt_block(pt, M.expand_key(key))
        self.assertEqual(ct.hex(), "8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(M.decrypt_block(ct, M.expand_key(key)), pt)

    def test_cbc_roundtrip(self):
        key, iv = os.urandom(32), os.urandom(16)
        for n in (0, 1, 15, 16, 17, 1000):
            data = os.urandom(n)
            self.assertEqual(M.cbc_decrypt(M.cbc_encrypt(data, key, iv), key, iv), data)


class TestText(unittest.TestCase):
    PW = M.personal_passphrase("Олександра", "Рязанцева", "тест")

    def test_prefix_like_openssl(self):
        self.assertTrue(M.encrypt_text(b"hi", self.PW).startswith("U2FsdGVkX1"))

    def test_roundtrip(self):
        msg = "Зустрічаємося завтра о 15:00".encode()
        self.assertEqual(M.decrypt_text(M.encrypt_text(msg, self.PW), self.PW), msg)

    def test_same_text_different_cipher(self):
        self.assertNotEqual(M.encrypt_text(b"abc", self.PW), M.encrypt_text(b"abc", self.PW))

    def test_wrong_key(self):
        c = M.encrypt_text(b"secret message", self.PW)
        with self.assertRaises(ValueError):
            M.decrypt_text(c, M.personal_passphrase("Інша", "Людина", "тест"))

    @unittest.skipUnless(shutil.which("openssl"), "openssl не встановлено")
    def test_openssl_compatible(self):
        c = M.encrypt_text("Привіт".encode(), self.PW)
        out = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "100000",
                              "-md", "sha256", "-a", "-A", "-pass", "pass:" + self.PW],
                             input=c.encode(), capture_output=True)
        self.assertEqual(out.stdout.decode(), "Привіт")


class TestExchange(unittest.TestCase):
    def setUp(self):
        self.a = M.make_profile("Олександра", "Рязанцева", "a@example.com", "s1")
        self.b = M.make_profile("Олександра", "Рязанцева", "b@example.com", "s2")

    def test_keys_from_personal_data_repeatable(self):
        again = M.make_profile("Олександра", "Рязанцева", "a@example.com", "s1")
        self.assertEqual(again["dh_public"], self.a["dh_public"])

    def test_shared_key_equal(self):
        self.assertEqual(M.shared_passphrase(self.a, M.public_card(self.b)),
                         M.shared_passphrase(self.b, M.public_card(self.a)))

    def test_card_has_no_private(self):
        card = M.public_card(self.a)
        self.assertNotIn("dh_private", card)
        self.assertNotIn("passphrase", card)

    def test_seal_with_attachment_and_tamper(self):
        tmp = tempfile.mkdtemp()
        f = os.path.join(tmp, "file.txt")
        with open(f, "w", encoding="utf-8") as fh:
            fh.write("вкладення")
        pw_a = M.shared_passphrase(self.a, M.public_card(self.b))
        pw_b = M.shared_passphrase(self.b, M.public_card(self.a))
        arm = M.seal("лист", pw_a, [f], "dh")
        p = M.open_sealed(arm, pw_b)
        self.assertEqual(p["text"], "лист")
        self.assertEqual(base64.b64decode(p["files"][0]["data"]).decode(), "вкладення")
        broken = arm.replace(arm.splitlines()[5][:10], arm.splitlines()[5][:9] + "A")
        with self.assertRaises(ValueError):
            M.open_sealed(broken, pw_b)

    def test_eml_analysis(self):
        tmp = tempfile.mkdtemp()
        path = M.make_eml("a@example.com", "b@example.com", "Тема",
                          M.seal("x", "k"), os.path.join(tmp, "l.eml"))
        info = M.analyze_eml(path)
        self.assertTrue(info["encrypted"])
        self.assertIn("Subject", [h for h, _ in info["headers"]])


if __name__ == "__main__":
    unittest.main()
