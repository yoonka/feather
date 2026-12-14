# DKIM

The `DKIM` adapter verifies inbound DKIM signatures with `Feather.DKIM`,
Feather's own RFC 6376 implementation (`rsa-sha256` and
`ed25519-sha256`). No external tool is needed.

Acts on the `DATA` phase.

See [`FeatherAdapters.SpamFilters.DKIM`](`FeatherAdapters.SpamFilters.DKIM`).

---

## Configuration

| Option | Default | Description |
|---|---|---|
| `:verifier` | `:builtin` | `:opendkim` is **deprecated**: shells out to `opendkim-testmsg`; will be removed. |
| `:bin` | `"opendkim-testmsg"` | **Deprecated**, `:opendkim` only. Setting it without `:verifier` selects `:opendkim`. |
| `:timeout` | `5_000` | How long the key lookups may take (ms); with `:opendkim`, the child-process timeout (`10_000`). |
| `:max_signatures` | `10` | Signatures checked at most. |
| `:ham_score` | `-1.0` | Score recorded on pass. |
| `:fail_score` | `6.0` | Score recorded on failure. |
| `:on_spam` | `:reject` | See `FeatherAdapters.SpamFilters.Action`. |
| `:on_defer` | `:pass` | Action when a key lookup fails temporarily. |

---

## Verdict mapping

| Signatures | Verdict |
|---|---|
| any signature passes | `{:ham, ham_score, [:dkim_pass]}` |
| none | `:skip` |
| one fails (bad signature, body changed, expired), and none passes or had a DNS failure | `{:spam, fail_score, [:dkim_fail]}` |
| a key lookup failed temporarily, and none passes | `:defer` |
| only unusable signatures (no key, revoked key, `rsa-sha1`), or ones that leave out part of the body (`l=`) | `:skip` |

Unusable signatures are treated like unsigned mail (RFC 6376 §6.1), and
a failure under a key published with `t=y` (testing) is ignored.

The deprecated `:opendkim` verifier keeps its old mapping: ham only when
every signature verifies, spam on any failure, `:skip` when unsigned,
`:defer` when the binary is missing. A warning is logged once when it is
in use.

---

## Example

```elixir
{FeatherAdapters.SpamFilters.DKIM,
 on_spam: {:tag_above, 5.0},
 on_defer: :pass}
```

---

## Limitations

The verdict carries only `:dkim_pass` / `:dkim_fail`, not the signing
domains. For per-signature results (`d=`, selector, failure reason) in
the delivered message, use `FeatherAdapters.AuthResults.DKIM` with the
`AuthenticationResults` transformer.

The [`DMARC`](dmarc.md) adapter does not rely on this verdict: it
verifies signatures itself and aligns on their `d=`.
