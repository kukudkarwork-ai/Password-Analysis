# password_strength.py
import math
import re

def estimate_pool_size(pw):
    pool = 0
    if re.search(r'[a-z]', pw): pool += 26
    if re.search(r'[A-Z]', pw): pool += 26
    if re.search(r'\d', pw): pool += 10
    if re.search(r'[^A-Za-z0-9]', pw): pool += 33  # rough for common symbols
    return pool

def estimate_entropy_bits(pw):
    pool = estimate_pool_size(pw)
    if pool == 0:
        return 0.0
    return len(pw) * math.log2(pool)

def strength_feedback(pw):
    tips = []
    if len(pw) < 8:
        tips.append("Make it at least 8 characters (longer is better).")
    if not re.search(r'[a-z]', pw):
        tips.append("Add lowercase letters.")
    if not re.search(r'[A-Z]', pw):
        tips.append("Add uppercase letters.")
    if not re.search(r'\d', pw):
        tips.append("Add digits.")
    if not re.search(r'[^A-Za-z0-9]', pw):
        tips.append("Add symbols (e.g. !@#$%).")
    if len(pw) >= 12 and re.search(r'[a-z]', pw) and re.search(r'[A-Z]', pw) and re.search(r'\d', pw) and re.search(r'[^A-Za-z0-9]', pw):
        tips.append("Looks strong — consider using a passphrase or a password manager for even better security.")
    return tips

def score_from_entropy(bits):
    # Simple mapping
    if bits < 28:
        return "Very weak"
    elif bits < 36:
        return "Weak"
    elif bits < 60:
        return "Moderate"
    elif bits < 80:
        return "Strong"
    else:
        return "Very strong"

def analyze_password(pw):
    bits = estimate_entropy_bits(pw)
    return {
        "length": len(pw),
        "pool_size_estimate": estimate_pool_size(pw),
        "entropy_bits": round(bits, 2),
        "score": score_from_entropy(bits),
        "feedback": strength_feedback(pw)
    }

if __name__ == "__main__":
    import getpass
    pw = getpass.getpass("Enter password to analyze (local only): ")
    result = analyze_password(pw)
    print("\nAnalysis:")
    for k,v in result.items():
        if k == "feedback":
            print(f"{k}:")
            for t in v:
                print("  -", t)
        else:
            print(f"{k}: {v}")
