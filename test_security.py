"""Quick tests for security_checks.py. Run:  python test_security.py"""
from security_checks import analyze_security

# (message, expected_risk_levels)
TESTS = [
    ("Your meeting is at 5 PM.", {"Low"}),
    ("Your order has arrived. Thanks for shopping!", {"Low"}),
    ("Win a free iPhone now! Click here: http://bit.ly/abc123", {"Medium", "High"}),
    ("URGENT! Verify your bank password: http://secure-login.bank-update.xyz", {"High"}),
    ("Congratulations! You won a prize. Claim it at http://192.168.4.5/win", {"High"}),
    ("Lunch tomorrow? I'll bring the notes. See https://www.wikipedia.org", {"Low"}),
    ("", None),  # empty input
]

passed = 0
for msg, expected in TESTS:
    out = analyze_security(msg)
    if expected is None:
        ok = "error" in out
        level = "error (empty input handled)"
    else:
        level = out["risk_level"]
        ok = level in expected
    passed += ok
    print(("PASS" if ok else "FAIL"), "|", level, "|", repr(msg[:55]))

print(f"\n{passed}/{len(TESTS)} tests passed")
