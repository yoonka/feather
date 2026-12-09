# ARC validation test suite

`validation.json` and `sign.json` are `tests/arc-draft-validation-tests.yml`
and `tests/arc-draft-sign-tests.yml` from
[ValiMail/arc_test_suite](https://github.com/ValiMail/arc_test_suite)
(commit `f137dcb`), converted from YAML to JSON unchanged. MIT licensed;
see `LICENSE.txt`. The private keys in `sign.json` are the suite's
published test keys.

`test/feather/arc_conformance_test.exs` runs `validation.json`. The
suite records "no chain status" (dkimpy returning nothing) as an empty
`cv`; RFC 8617 §5.2 treats that as `fail`, and the test does too.

`test/feather/arc_seal_conformance_test.exs` runs `sign.json`. The
expected values come from dkimpy's "standardized" output, which writes
`b=` without line breaks. Feather folds `b=`, and the seal signs the
AMS as written, so seal signatures differ from the suite's while
signing the same content; the test checks seals by recomputing them
(see the test).
