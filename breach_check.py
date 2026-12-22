"""Breached-password check using HIBP Pwned Passwords (k-anonymity range API).

Only the first 5 hex characters of the SHA-1 hash ever leave this machine.
"""
import hashlib
import urllib.error
import urllib.request

API = "https://api.pwnedpasswords.com/range/"


def pwned_count(password: str, timeout: float = 5.0) -> int | None:
    """Return how many times the password appears in known breaches.

    0    -> not found
    >0   -> found (that many times)
    None -> the check couldn't run (offline, timeout, API error)
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    req = urllib.request.Request(
        API + prefix,
        headers={"Add-Padding": "true", "User-Agent": "password-strength-checker"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError):
        return None

    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate == suffix and count.isdigit():
            return int(count)
    return 0


def breach_message(password: str) -> str:
    n = pwned_count(password)
    if n is None:
        return "Breach check unavailable (offline?). Strength score still applies."
    if n == 0:
        return "Not found in known breaches."
    return f"Found in {n:,} breaches. Don't use this password."
