"""Tests for strength.py (NIST 2025 scoring)."""
import unittest

from strength import score_password


class TestStrength(unittest.TestCase):
    def test_common_password_weak(self):
        result = score_password("password")
        self.assertEqual(result["verdict"], "Weak")

    def test_minimum_length_15(self):
        result = score_password("a" * 15)
        self.assertGreaterEqual(result["score"], 30)

    def test_long_lowercase_passphrase_moderate(self):
        result = score_password("correct horse battery staple trail")
        self.assertGreaterEqual(result["score"], 45)

    def test_repeated_characters_are_weak(self):
        self.assertEqual(score_password("a" * 40)["verdict"], "Weak")

    def test_mixed_classes_strong(self):
        result = score_password("Correct Horse Battery Staple 42!")
        self.assertGreaterEqual(result["score"], 75)


if __name__ == "__main__":
    unittest.main()
