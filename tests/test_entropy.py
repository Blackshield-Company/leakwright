import math
import unittest

from leakwright.entropy import shannon_entropy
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


if __name__ == "__main__":
    unittest.main()
