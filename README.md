# Password Strength Checker

A small Python password-strength checker that scores a password against NIST SP 800-63B (2025) and privately checks whether it has appeared in a known data breach (Have I Been Pwned).

## What changed vs. old checkers

NIST 2025 removes the old "must contain an uppercase letter, a number and a symbol" composition rules and sets **15 characters** as the minimum length for a memorized secret. This checker follows that: length is the dominant signal, and no character class is required.

A long password still isn't safe if attackers already have it in their wordlists, so the checker also asks HIBP's Pwned Passwords API whether the password is known to be breached.

## Breached-password check (private by design)

After scoring strength, the checker asks Have I Been Pwned's Pwned Passwords API whether the password has shown up in a known data breach. A long, complex password is still unsafe if attackers already have it in their wordlists.

Why your password stays private:

* The password is hashed locally with SHA-1. The plain password never leaves your machine.
* Only the first 5 characters of that hash are sent (k-anonymity). Each 5-character prefix matches hundreds of different hashes, so the API can't tell which one is yours.
* The API sends back every hash suffix for that prefix, and the match happens locally.
* The Add-Padding header pads each response to a random size, so someone watching the network can't guess the prefix from the response length.
* The check runs once on submit, not on every keystroke, so partial passwords are never sent.
* No API key or account is needed, and nothing is logged or stored.

If the API can't be reached, the tool says the breach check is unavailable rather than calling the password safe.

## Install

Requires Python 3. No external packages.

## Usage

```text
python3 main.py
Password: <type your password; input is hidden>
```

The check runs once when you press Enter — never per keystroke — so partial passwords are never sent.

## Sample output

```text
Strength: Strong (84/100)
  - Length 18: meets the NIST 2025 minimum of 15.
  - Mixes character classes (helps, but is not required).
  - Estimated entropy 70 bits (strong).

Not found in known breaches.
```

And for a known-bad password:

```text
Strength: Weak (8/100)
  - Length 8: too short.
  - This password appears in common wordlists; do not use it.

Found in 52,372,427 breaches. Don't use this password.
```

## Limitations

* The breach check needs network access to api.pwnedpasswords.com. If it cannot be reached, the tool reports the check as unavailable instead of calling the password safe.
* The common-password list is small and illustrative, not exhaustive.
* This is a learning/demo tool, not a production password vault.

## Tests

```text
python3 -m unittest tests/test_strength.py
```

## MITRE mapping

The repeat-failure detection pattern in this family of tools maps to **MITRE ATT&CK T1110 Brute Force**: an attacker guessing passwords against an authentication interface. The Log Analyzer sibling project detects that from the log side (repeated failed logins by source address).

## License

Personal learning project.
