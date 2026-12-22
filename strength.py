"""Password strength scoring aligned to NIST SP 800-63B (2025).

NIST 2025 drops the old "must contain uppercase, a number and a symbol"
composition rules and sets 15 characters as the minimum length for a
memorized secret. A long password built from random words scores higher
than a short complex one, because length beats composition.
"""
import math
import string
import unittest

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123",
    "password1", "monkey", "dragon", "baseball", "football",
    "letmein", "welcome", "shadow", "sunshine", "princess",
}

MIN_LENGTH = 15


def score_password(password: str) -> dict:
    """Return a score (0-100), a verdict, and human-readable reasons.

    NIST 2025: no mandatory character classes. Length is the dominant
    signal; a known-bad password is forced to Weak.
    """
    reasons = []
    score = 0
    length = len(password)

    # Length (NIST 2025 minimum is 15).
    if length >= 20:
        score += 40
        reasons.append(f"Length {length}: very long (good).")
    elif length >= MIN_LENGTH:
        score += 30
        reasons.append(f"Length {length}: meets the NIST 2025 minimum of 15.")
    elif length >= 10:
        score += 15
        reasons.append(f"Length {length}: below the NIST 2025 minimum of 15.")
    else:
        reasons.append(f"Length {length}: too short.")

    # Variety (reward, never a requirement).
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c not in string.ascii_letters + string.digits for c in password)
    classes = sum([has_lower, has_upper, has_digit, has_symbol])
    if classes == 4:
        score += 20
        reasons.append("Mixes all four character classes (helps, but is not required).")
    elif classes == 3:
        score += 15
        reasons.append("Mixes three character classes (helps, but is not required).")
    elif classes == 2:
        score += 8
        reasons.append("Uses two character classes.")
    elif classes == 1:
        score += 3
        reasons.append("Uses one character class.")

    # Upper bound for uniformly random characters from the observed classes.
    # Human-chosen passwords usually have substantially less entropy.
    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32
    if pool_size > 0 and length > 0:
        entropy = length * math.log2(pool_size)
        if entropy >= 60:
            score += 20
            reasons.append(f"Estimated entropy {entropy:.0f} bits (strong).")
        elif entropy >= 40:
            score += 8
            reasons.append(f"Estimated entropy {entropy:.0f} bits (adequate).")
        else:
            reasons.append(f"Estimated entropy {entropy:.0f} bits (low).")

    score = max(0, min(100, score))

    # A known-bad password is forced to Weak no matter what else it has.
    if length >= 4 and len(set(password)) == 1:
        score = min(score, 30)
        reasons.append("Repeated characters are easy to guess.")

    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 8)
        reasons.append("This password appears in common wordlists; do not use it.")

    if score >= 75:
        verdict = "Strong"
    elif score >= 45:
        verdict = "Moderate"
    else:
        verdict = "Weak"

    return {"score": score, "verdict": verdict, "reasons": reasons}


if __name__ == "__main__":
    unittest.main()
