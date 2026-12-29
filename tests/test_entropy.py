import math
import random
import unittest

from leakwright.entropy import shannon_entropy
from leakwright.values import is_random_enough
from tests.support import high_entropy_value, low_entropy_value


class EntropyTests(unittest.TestCase):
    def test_empty_and_uniform(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("a"), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)

    def test_unique_string_is_log2_length(self) -> None:
        value = "abcd"
        self.assertAlmostEqual(shannon_entropy(value), math.log2(len(value)))

    def test_thresholds_separate_placeholders_from_mixed_values(self) -> None:
        self.assertLess(shannon_entropy(low_entropy_value()), 3.5)
        self.assertGreaterEqual(shannon_entropy(high_entropy_value()), 3.5)

    def test_hex_discount_applies_to_mixed_case(self) -> None:
        mixed = "1BedB2Afc15fCA5aA255F7efA5ABf2bA"
        self.assertLess(shannon_entropy(mixed), 3.5)
        self.assertTrue(is_random_enough(mixed, 3.5))
        self.assertFalse(is_random_enough(mixed, 5.0))

    def test_hex_lengths_do_not_collapse_between_20_and_23(self) -> None:
        rng = random.Random(20261228)
        for length in (16, 20, 23, 24):
            values = [
                "".join(rng.choice("0123456789abcdef") for _ in range(length))
                for _ in range(200)
            ]
            passed = sum(is_random_enough(value, 3.5) for value in values)
            self.assertGreaterEqual(passed / len(values), 0.9, msg=str(length))


if __name__ == "__main__":
    unittest.main()
