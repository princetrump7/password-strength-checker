"""Password strength checker: score + one-shot HIBP breach check on submit."""
import getpass

from breach_check import breach_message
from strength import score_password


def main() -> None:
    password = getpass.getpass("Password: ")
    if not password:
        print("No password entered.")
        return

    result = score_password(password)
    print(f"\nStrength: {result['verdict']} ({result['score']}/100)")
    for reason in result["reasons"]:
        print(f"  - {reason}")

    print("\n" + breach_message(password))


if __name__ == "__main__":
    main()
