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


if __name__ == "__main__":
    unittest.main()
