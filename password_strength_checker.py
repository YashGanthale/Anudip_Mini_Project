"""Password Strength Checker.

This program evaluates a password locally and gives a score, strength label,
passed checks, and improvement suggestions.
"""

COMMON_PASSWORDS = {
    "password",
    "password123",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "letmein",
    "welcome",
    "iloveyou",
    "abc123",
}


def has_sequence(password):
    """Return True when the password contains a simple ascending sequence."""
    lowered = password.lower()
    sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop"]
    return any(lowered[i : i + 4] in sequence for sequence in sequences for i in range(max(len(lowered) - 3, 0)))


def has_repeated_run(password):
    """Return True when one character repeats 3 or more times continuously."""
    return any(password[index] == password[index + 1] == password[index + 2] for index in range(max(len(password) - 2, 0)))


def get_strength_label(score):
    if score >= 85:
        return "Very Strong"
    if score >= 70:
        return "Strong"
    if score >= 50:
        return "Medium"
    if score >= 30:
        return "Weak"
    return "Very Weak"


def check_password_strength(password):
    checks = {
        "Good length": len(password) >= 8,
        "Excellent length": len(password) >= 12,
        "Contains lowercase letters": any(char.islower() for char in password),
        "Contains uppercase letters": any(char.isupper() for char in password),
        "Contains numbers": any(char.isdigit() for char in password),
        "Contains special characters": any(not char.isalnum() for char in password),
    }

    score = 0
    score += 20 if checks["Good length"] else 0
    score += 10 if checks["Excellent length"] else 0
    score += 15 if checks["Contains lowercase letters"] else 0
    score += 15 if checks["Contains uppercase letters"] else 0
    score += 15 if checks["Contains numbers"] else 0
    score += 20 if checks["Contains special characters"] else 0

    penalties = []
    if password.lower() in COMMON_PASSWORDS:
        score -= 45
        penalties.append("Password is too common")
    if has_sequence(password):
        score -= 10
        penalties.append("Password contains a simple sequence")
    if has_repeated_run(password):
        score -= 10
        penalties.append("Password contains repeated characters")

    score = max(0, min(score, 100))

    suggestions = []
    if not checks["Good length"]:
        suggestions.append("Use at least 8 characters")
    if not checks["Excellent length"]:
        suggestions.append("Use 12 or more characters for better security")
    if not checks["Contains lowercase letters"]:
        suggestions.append("Add lowercase letters")
    if not checks["Contains uppercase letters"]:
        suggestions.append("Add uppercase letters")
    if not checks["Contains numbers"]:
        suggestions.append("Add numbers")
    if not checks["Contains special characters"]:
        suggestions.append("Add special characters such as @, #, $, or !")
    if password.lower() in COMMON_PASSWORDS:
        suggestions.append("Avoid common passwords")
    if has_sequence(password):
        suggestions.append("Avoid simple sequences like abcd or 1234")
    if has_repeated_run(password):
        suggestions.append("Avoid repeating the same character many times")

    return {
        "score": score,
        "label": get_strength_label(score),
        "checks": checks,
        "penalties": penalties,
        "suggestions": suggestions,
    }


def print_report(password):
    result = check_password_strength(password)

    print("\nPassword Score:", f"{result['score']}/100")
    print("Strength Level:", result["label"])

    print("\nPassed Checks:")
    passed = [name for name, status in result["checks"].items() if status]
    if passed:
        for item in passed:
            print("-", item)
    else:
        print("- No checks passed yet")

    if result["penalties"]:
        print("\nWarnings:")
        for warning in result["penalties"]:
            print("-", warning)

    print("\nSuggestions:")
    if result["suggestions"]:
        for suggestion in result["suggestions"]:
            print("-", suggestion)
    else:
        print("- Password already meets the recommended checks")

    print("-" * 40)


def main():
    print("Password Strength Checker")
    print("Type q to quit.")

    while True:
        password = input("\nEnter your password: ")

        if password.lower() == "q":
            print("Exiting password checker.")
            break

        if not password:
            print("Password cannot be empty. Please try again.")
            continue

        print_report(password)


if __name__ == "__main__":
    main()
