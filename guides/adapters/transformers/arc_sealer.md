# ARC Sealer

The `ARCSealer` transformer adds an ARC Set (RFC 8617) to messages
Feather sends on to another domain, so the next receiver can see they
passed SPF, DKIM and DMARC when they reached Feather.

See [`FeatherAdapters.Transformers.ARCSealer`](`FeatherAdapters.Transformers.ARCSealer`)
and, for a step-by-step setup with keys and DNS, the
[ARC how-to](../../how_to/set_up_arc.md).

---

## Configuration

| Option | Default | Description |
|---|---|---|
| `:authserv_id` | *required* | The authserv-id in the `ARC-Authentication-Results`; normally the same as the `AuthenticationResults` transformer's. |
| `:domain` | *required* | `d=` of the message signature and seal. |
| `:selector` | *required* | `s=`; the key is published at `{selector}._domainkey.{domain}`. |
| `:private_key` | *required* | Path to the PEM key: RSA (PKCS#1 or PKCS#8) or Ed25519 (PKCS#8). |
| `:encrypted` | none | Passphrase of an encrypted key. |
| `:algorithm` | none | `:rsa_sha256` or `:ed25519_sha256`, checked against the key. |
| `:headers` | DKIM list + `dkim-signature` | Header names the message signature covers. `Authentication-Results` and ARC fields are always left out. |
| `:oversign` | `["from"]` | Names signed once more than they occur, so they cannot be added later. |
| `:canonicalization` | `{:relaxed, :relaxed}` | The message signature's `{header, body}`. The seal always uses relaxed. |
| `:timeout` | `5_000` | DNS timeout (ms) when the chain has to be validated here. |

---

## Behaviour

| Situation | Result |
|---|---|
| No chain on the message | Set `i=1` with `cv=none`. |
| A valid chain of N sets | Set `i=N+1` with `cv=pass`. |
| A chain broken on arrival | Set `i=N+1` with `cv=fail`, whose seal covers only itself (§5.1.2). |
| The newest seal already says `cv=fail` | Not sealed; logged at info. |
| 50 sets already | Not sealed. |
| A chain not checked on arrival, and broken now | Not sealed; logged as an error. |
| Key unreadable, no `From:` | Not sealed; logged as an error. |

The message is never held back: when it cannot be sealed it goes out
unsealed.

The chain status comes from `meta[:arc]`, set by
`FeatherAdapters.AuthResults.ARC` on arrival: put that adapter in the
pipeline. Without it, or if the `ARC-*` fields changed since, the sealer
validates the chain itself. But it sees the message after the other
transformers, and anything they changed breaks the chain. A chain that
fails that check is not sealed, rather than recorded as broken.

---

## Example

```elixir
{FeatherAdapters.Delivery.MXDelivery,
 domain: "mx.example.com",
 transformers: [
   {FeatherAdapters.Transformers.DKIMSigner,
    selector: "mail", domain: "example.com",
    private_key: "/etc/feather/dkim/mail.pem"},
   {FeatherAdapters.Transformers.ARCSealer,
    authserv_id: "mx.example.com",
    domain: "example.com",
    selector: "arc",
    private_key: "/etc/feather/dkim/arc.pem"}
 ]}
```

---

## Placement

- **Last** in `:transformers`, after `DKIMSigner` and anything else that
  changes the message. The message signature covers the message as it
  leaves; RFC 8617 §5.1 requires every change to happen before sealing.
- On the route that delivers to **other domains**. Sealing mail that
  goes to a local mailbox gains nothing.
- The border MTA in front of it must **keep** incoming `ARC-*` fields:
  don't list them in its `HeaderSanitizer`.
