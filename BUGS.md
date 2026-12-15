# Bug Fix Documentation

## Bug 1: parse_syslog_ts()
- **Problem:** Failed to parse syslog timestamps containing extra spaces.
- **Fix:** Used `split()` to handle multiple spaces correctly.
- **Test:** `test_parse_syslog_ts`

## Bug 2: is_private_ip()
- **Problem:** Incorrectly identified IP addresses starting with "10" as private.
- **Fix:** Added proper RFC 1918 range checks.
- **Test:** `test_is_private_ip`

## Bug 3: defang()
- **Problem:** Replaced only the first dot in a string.
- **Fix:** Replaced all dots with `[.]`.
- **Test:** `test_defang`

## Bug 4: shannon_entropy()
- **Problem:** Used `log10()` instead of `log2()`.
- **Fix:** Changed to `math.log2()` to calculate entropy in bits.
- **Test:** `test_shannon_entropy`

## Bug 5: roundup()
- **Problem:** Used Python's `round()` instead of CVSS rounding rules.
- **Fix:** Implemented the CVSS roundup calculation.
- **Test:** `test_roundup`

## Bug 6: cvss_severity()
- **Problem:** Classified a CVSS score of 9.0 as High.
- **Fix:** Corrected the severity threshold so 9.0 is Critical.
- **Test:** `test_cvss_severity`

## Test Results
- Total tests: 15
- Passed: 15
- Failed: 0
