import unittest

from leakwright.redact import redact
from tests.support import aws_access_key_id, private_key


class RedactTests(unittest.TestCase):
    def test_short_value_is_fully_masked(self) -> None:
        self.assertEqual(redact("abcd"), "****")

    def test_keeps_start_and_hides_rest(self) -> None:
        secret = aws_access_key_id()
        masked = redact(secret)
        self.assertNotEqual(masked, secret)
        self.assertNotIn(secret, masked)
        self.assertTrue(masked.startswith(secret[:4]))
        self.assertFalse(masked.endswith(secret[-4:]))
        self.assertIn("*", masked)

    def test_shows_at_most_a_quarter(self) -> None:
        for length in range(1, 81):
            shown = len(redact("a" * length).replace("*", ""))
            self.assertLessEqual(shown, length / 4, msg=str(length))
            self.assertLessEqual(shown, 8)

    def test_private_key_material_is_not_retained(self) -> None:
        secret = private_key()
        masked = redact(secret)
        self.assertNotIn("KEYDATA", masked)
        self.assertIn("[redacted]", masked)

    def test_short_and_multiline_values_leak_no_characters(self) -> None:
        for secret in ("PRIVATE KEY", "ab\ncd", "x\ry", "\n".join(["ab"] * 4)):
            masked = redact(secret)
            self.assertNotIn("\n", masked)
            self.assertNotIn("\r", masked)
            for ch in set(secret) - {"*", "\n", "\r"}:
                self.assertNotIn(ch, masked)

        multiline = "header\n" + "Ab9Xy7Zq" * 4 + "\nfooter"
        masked = redact(multiline)
        self.assertEqual(masked, "****[redacted]")

    def test_control_characters_removed_from_visible_affixes(self) -> None:
        masked = redact("\x1b[2Jabcdefghijklmno\x07")
        self.assertNotIn("\x1b", masked)
        self.assertNotIn("\x07", masked)
        for secret in ("", "a", "ab\ncd", "PRIVATE KEY", "x" * 15, "x" * 16, "x" * 32, "x" * 80, "x" * 81):
            out = redact(secret)
            self.assertNotIn("\n", out)
            self.assertNotIn("\r", out)


if __name__ == "__main__":
    unittest.main()
