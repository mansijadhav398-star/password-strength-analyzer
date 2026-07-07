import re
from zxcvbn import zxcvbn

# Load common passwords
def load_common_passwords():
    try:
        with open("common_passwords.txt", "r") as file:
            return set(file.read().splitlines())
    except:
        return set()

common_passwords = load_common_passwords()

# Check password complexity
def check_complexity(password):
    length = len(password)
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[!@#$%^&*(),.?\":{}|<>]", password))

    score = 0

    if length >= 8:
        score += 1
    if has_upper:
        score += 1
    if has_lower:
        score += 1
    if has_digit:
        score += 1
    if has_symbol:
        score += 1

    return score, {
        "length": length,
        "uppercase": has_upper,
        "lowercase": has_lower,
        "digit": has_digit,
        "symbol": has_symbol
    }

# Check dictionary attack
def check_dictionary(password):
    return password.lower() in common_passwords

# Check common patterns
def check_patterns(password):
    patterns = [
        r"1234",
        r"abcd",
        r"qwerty",
        r"(.)\1\1",  # repeated characters
    ]
    
    for pattern in patterns:
        if re.search(pattern, password.lower()):
            return True
    return False

# Final strength evaluation
def evaluate_password(password):
    complexity_score, details = check_complexity(password)
    is_common = check_dictionary(password)
    has_pattern = check_patterns(password)

    zxcvbn_score = zxcvbn(password)['score']

    final_score = complexity_score + zxcvbn_score

    if is_common:
        return "Very Weak ❌ (Common Password)"
    elif has_pattern:
        return "Weak ⚠️ (Pattern Detected)"
    elif final_score <= 3:
        return "Weak ❌"
    elif final_score <= 6:
        return "Medium ⚠️"
    else:
        return "Strong ✅"

# Run program
if __name__ == "__main__":
    print("🔐 Password Strength Analyzer")
    password = input("Enter your password: ")

    result = evaluate_password(password)
    print(f"\nPassword Strength: {result}")
