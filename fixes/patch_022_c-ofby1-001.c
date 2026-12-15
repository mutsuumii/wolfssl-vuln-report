# Off-by-one in buffer boundary
# CWE-193 | Severity: HIGH
# File: tests/unit-mcdc/test_random_whitebox.c line 1340

**Risk:** Loop using <= instead of < on buffer size. Final iteration writes one byte past the buffer end.

**Fix:** Use < instead of <= in boundary comparisons. Keep separate tracking variable for string length vs buffer size.
