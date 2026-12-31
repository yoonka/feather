# ARC validation test suite

`validation.json` is `tests/arc-draft-validation-tests.yml` from
[ValiMail/arc_test_suite](https://github.com/ValiMail/arc_test_suite)
(commit `f137dcb`), converted from YAML to JSON unchanged. MIT licensed;
see `LICENSE.txt`.

Run by `test/feather/arc_conformance_test.exs`. The suite records
"no chain status" (dkimpy returning nothing) as an empty `cv`; RFC 8617
§5.2 treats that as `fail`, and the test does too.
