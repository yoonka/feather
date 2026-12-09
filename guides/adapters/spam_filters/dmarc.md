# DMARC

The `DMARC` adapter enforces the From-domain's DMARC policy by
composing the SPF verdict produced earlier in the pipeline and its own
DKIM check (`Feather.DKIM`) with the policy record at
`_dmarc.<from-domain>`.

See [`FeatherAdapters.SpamFilters.DMARC`](`FeatherAdapters.SpamFilters.DMARC`).

---

## Pipeline ordering

`DMARC` **must** come after `SPF`, whose verdict it reads from
`meta[:spam]`. It verifies DKIM signatures itself, so the `DKIM` spam
filter is optional (keep it if you want its score). Place it on the
`DATA` phase so the `From:` header is parsable.

```text
… → SPF (MAIL) → DKIM (DATA) → DMARC (DATA) → …
```

---

## Configuration

| Option | Default | Description |
|---|---|---|
| `:mode` | `:enforce` | `:report_only` records the result without producing spam verdicts. |
| `:policy_override` | `nil` | `:none \| :quarantine \| :reject` to ignore the published `p=`. |
| `:scores` | see below | `policy → score` mapping. |
| `:timeout` | `3_000` | DNS lookup timeout (ms), for the policy record and DKIM keys. |
| `:on_spam` | `:reject` | See `FeatherAdapters.SpamFilters.Action`. |
| `:on_defer` | `:pass` | Action when the policy record can't be looked up. |
| `:trusted_arc_sealers` | `[]` | Domains whose ARC seal you trust; a failure they vouch for is waived (see below). |

Default scoring:

```elixir
%{none: 0.0, quarantine: 6.0, reject: 10.0}
```

---

## Verdict mapping

| Situation | Verdict |
|---|---|
| No `From:` header / no DMARC record | `:skip` |
| Several `From:` fields, or addresses in different domains | `{:spam, 10.0, [:dmarc_fail, :multiple_from]}` |
| No well-formed address in `From:` | `{:spam, 10.0, [:dmarc_fail, :bad_from]}` |
| SPF *or* DKIM aligned | `{:ham, 0.0, [:dmarc_pass]}` |
| Both fail, a trusted ARC sealer recorded a pass | `{:ham, 0.0, [:dmarc_fail, :arc_override]}` |
| Both fail, `p=none` | `{:ham, 0.0, [:dmarc_fail, :p_none]}` |
| Both fail, `p=quarantine` | `{:spam, 6.0, [:dmarc_fail, :p_quarantine]}` |
| Both fail, `p=reject` | `{:spam, 10.0, [:dmarc_fail, :p_reject]}` |
| `pct=` skips the sample | `{:ham, 0.0, [:dmarc_fail, …, :pct_skipped]}` |
| Policy record lookup fails | `:defer` |
| Would fail under `p=quarantine` or `p=reject`, but the DKIM key lookup of an aligned signature failed, or SPF had a temporary error for an aligned domain | `{:defer, score, [:dmarc_temperror, …]}` |

The last follows `:on_spam`, except that a rejection is temporary (`451`):
the check may pass when the sender tries again. `:on_defer` doesn't
apply, because accepting the message would let a forger through by
naming a subdomain whose DNS is broken.

A missing or hanging `spfquery` is a temporary SPF error too. Until it is
fixed, mail whose SPF domain aligns gets the `451` unless it passes by DKIM.

A failure is waived for a trusted ARC sealer when the message's ARC
chain validates and a set sealed by a listed domain (or a subdomain)
recorded `dmarc=pass` for the same `From:` domain. The chain comes from
`meta[:arc]` (`FeatherAdapters.AuthResults.ARC`) or is validated here.
If one of the chain's keys can't be looked up, the message gets the same
`451`. See [Set up ARC](../../how_to/set_up_arc.md).

---

## Alignment

| Mode | Behaviour |
|---|---|
| `:strict` | Exact domain equality. |
| `:relaxed` (default) | Same organizational domain, by the public suffix list: `mail.example.com` and `news.example.com` align, `a.co.uk` and `b.co.uk` do not. |

Read from the DMARC record's `aspf=` and `adkim=` tags.

DKIM alignment compares the From domain with the `d=` of each
signature that verifies. A valid signature by any other domain does not
align: a sender who signs with their own domain cannot pass DMARC for a
From domain they do not control. Signatures are only verified when SPF
did not already align, and only those whose `d=` would align.

---

## Example

```elixir
{FeatherAdapters.SpamFilters.DMARC,
 mode: :enforce,
 on_spam: :reject,
 on_defer: :pass}
```

For a soft rollout, use `mode: :report_only` first — verdicts are
recorded in `meta[:spam]` and visible to logging, but no message is
rejected.
