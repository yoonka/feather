# Set up ARC (verify and seal)

ARC, the *Authenticated Received Chain* (RFC 8617), keeps the evidence
that a message passed SPF, DKIM and DMARC when an intermediary forwards
it on.

This guide sets up both halves in Feather:

1. **Verify** the ARC chain on mail that arrives at the border MTA.
2. **Seal** mail that Feather forwards to another domain.

You can verify without sealing. To seal, verify too: the sealer records
the chain as it arrived, and can no longer check it once other
transformers have changed the message.

---

## Why ARC

When a message is forwarded (an alias pointing at a Gmail address, a
mailing list, a filtering gateway in front of a hosted mailbox
provider), two things break:

- **SPF**: the next receiver sees the forwarder's IP, which the author's
  domain never authorized.
- **DKIM**: if the forwarder changes the message (a subject tag, a
  footer), the author's signature no longer verifies.

With both broken, DMARC fails, and a strict `p=reject` policy can bounce
legitimate mail. ARC lets each intermediary record what it saw on
arrival and seal that record. The final receiver can then see that the
message passed when it reached the forwarder, and decide whether to
trust the forwarder's word.

An ARC chain is a series of *ARC Sets*, one added by each intermediary.
Each set is three header fields:

| Field | What it holds |
|---|---|
| `ARC-Authentication-Results` (AAR) | The results this hop found, like `Authentication-Results`, with an instance number `i=` |
| `ARC-Message-Signature` (AMS) | A DKIM-style signature over the message as this hop sent it on |
| `ARC-Seal` (AS) | A signature over every set so far, with the chain status this hop saw (`cv=none`, `pass` or `fail`) |

---

## Part 1: Verify on the border MTA

Add `FeatherAdapters.AuthResults.ARC` to the border MTA's pipeline,
before DMARC, and render the results with the `AuthenticationResults`
transformer:

```elixir
mta_pipeline = [
  {FeatherAdapters.AuthResults.SPF, on_fail: :pass_through},
  {FeatherAdapters.AuthResults.DKIM, on_fail: :pass_through},
  {FeatherAdapters.AuthResults.ARC, []},
  {FeatherAdapters.AuthResults.DMARC, on_fail: :pass_through},

  {FeatherAdapters.Routing.ByDomain,
   routes: %{
     "example.com" =>
       {FeatherAdapters.Delivery.SMTPForward,
        server: "127.0.0.1",
        port: 2528,
        transformers: [
          {FeatherAdapters.Transformers.HeaderSanitizer,
           headers: ~w(authentication-results x-spam-status x-spam-flag x-spam-score)},
          {FeatherAdapters.Transformers.AuthenticationResults,
           authserv_id: "mx.example.com"}
        ]},
     :default => {FeatherAdapters.Delivery.SimpleRejectDelivery, []}
   }}
]
```

The full version is in `config/examples/inbound_auth_results.exs`.

### Keep `ARC-*` headers on the border MTA

Do **not** list `arc-seal`, `arc-message-signature` or
`arc-authentication-results` in the border MTA's `HeaderSanitizer`.
Like `DKIM-Signature`, they are signed evidence: a forged one fails
verification, and stripping a real one breaks the chain for every later
hop.

The `HeaderSanitizer` *defaults* do strip them, which is right for the
submission (MSA) hop: a message your own users submit has no chain yet,
and the client is not trusted to supply one.

### What you get

The delivered message carries an `arc=` result:

```
Authentication-Results: mx.example.com;
	spf=fail smtp.mailfrom=lists.example.org;
	dkim=fail reason="body hash mismatch" header.d=example.org header.s=sel1;
	arc=pass header.oldest-pass=0 smtp.remote-ip=192.0.2.10;
	dmarc=fail header.from=example.org
```

| Result | Meaning |
|---|---|
| `arc=none` | The message has no ARC chain. |
| `arc=pass` | Every seal verifies and the newest message signature verifies. `header.oldest-pass` is the oldest set whose message signature still verifies (`0`: all do). |
| `arc=fail` | The chain is broken; `reason` says where. Treat it like no chain (RFC 8617 §5.2). |

The adapter never rejects mail. The chain, including who sealed each set
and what results they recorded, is on `meta[:arc]`
(`Feather.ARC.Result`) for later adapters to use.

### Waive DMARC failures for forwarders you trust

On its own, the `arc=` result changes nothing: a message that fails
DMARC still fails. To accept mail that a forwarder you know vouches for,
list its sealing domain in `:trusted_arc_sealers` on the DMARC adapter:

```elixir
{FeatherAdapters.AuthResults.ARC, []},
{FeatherAdapters.AuthResults.DMARC,
 on_fail: :reject,
 trusted_arc_sealers: ["google.com", "lists.example.org"]}
```

A DMARC failure is then waived when **all** of these hold:

- the ARC chain validates (`arc=pass`);
- one of its sets was sealed by a listed domain, or a subdomain of one;
- that set's own message signature still verifies, so the trusted sealer
  handed the message over, or no later hop changed it. Seals alone don't
  show that: they only cover ARC fields, and a set can be copied onto
  another message;
- that message signature covers `From:` and the whole body: one with
  `l=`, or without `from` in `h=`, never counts;
- that set's `ARC-Authentication-Results` records `dmarc=pass`, and no
  other DMARC result, with the same `header.from` as the message's
  `From:` domain. It is read strictly: an unbalanced quote or comment,
  `dmarc = fail` with spaces, a property given twice, or more than 4 KB,
  and the set doesn't count.

The result is still recorded as `dmarc=fail`, because that is what DMARC
found here, with the reason:

```
dmarc=fail reason="trusted ARC sealer lists.example.org (i=1) recorded dmarc=pass"
	header.from=bank.example
```

If one of the chain's keys can't be looked up, a message that could
otherwise be waived gets a `451` instead of a rejection, so the sender
tries again. That has costs:

- anyone can get a `451` instead of a `550` for their own failing mail,
  by adding a made-up set that names a trusted domain and whose key
  sits at a name that never answers. They can't do it to someone else's
  mail, and the message is never accepted;
- each attempt holds the connection for up to the DNS timeout;
- the difference between `451` and `550` tells a prober which domains
  you trust;
- a genuine forwarded message with a dead domain somewhere in its chain
  is deferred until the sender gives up, instead of bouncing at once.

When the failure is waived, `on_fail: :reject` does not reject it, and `meta[:dmarc_override]` holds
the set relied on. `FeatherAdapters.SpamFilters.DMARC` takes the same
option and returns ham tagged `:arc_override` instead of a spam verdict.

**List `AuthResults.ARC` before the DMARC adapter; the order is
required.** The DMARC adapter uses the chain `AuthResults.ARC` recorded
in the session's meta, and until the session clears that meta between
the messages of a connection, a DMARC adapter listed first can read the
chain of an earlier message on the same connection. Without
`AuthResults.ARC` in the pipeline at all, the DMARC adapter validates
the chain itself, and only when DMARC fails.

`:trusted_arc_sealers` must be a list; anything else is refused at
startup.

> Only list intermediaries you know and that check mail properly: a
> trusted sealer can make any message it handled pass your DMARC check.
> That includes replays: a genuine message it sealed, resent with
> whatever its message signature didn't cover (a `Reply-To:` added, say),
> is waived too, as a replayed DKIM signature would pass.
> Large mailbox providers whose users forward mail to you (Gmail seals
> as `google.com`) and your own mailing list servers are the usual
> choices. A provider's sealing domain is the `d=` of the `ARC-Seal` it
> adds; check a forwarded message to be sure.

---

## Part 2: Seal mail you forward

Seal on the route that sends mail on to *another* organisation's
servers: forwarding off-site, or a gateway passing mail to the hosted
provider that keeps the mailboxes (Microsoft 365, Google Workspace).
Sealing mail delivered to a local mailbox gains nothing.

### 1. Create a key

RSA 2048 is the safe choice. Ed25519 works in Feather, but few receivers
verify Ed25519 ARC yet.

```bash
openssl genrsa -out /etc/feather/dkim/arc.pem 2048
```

You can reuse your DKIM key instead, with the same selector.

### 2. Publish the public key

The key is published like a DKIM key, at
`{selector}._domainkey.{domain}`. Print the TXT record value:

```bash
mix run --no-start -e 'File.read!("/etc/feather/dkim/arc.pem") |> Feather.DKIM.Key.load_private() |> elem(1) |> Feather.DKIM.Key.record() |> IO.puts()'
```

and publish it, for selector `arc` and domain `gateway.example.com`:

```
arc._domainkey.gateway.example.com.  IN TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqh..."
```

Long values must be split into several quoted strings of up to 255
characters; most DNS providers do this for you.

### 3. Add the sealer to the forwarding route

Put `FeatherAdapters.Transformers.ARCSealer` **last** in the
`:transformers` of the delivery adapter that sends mail on, after
`DKIMSigner` and anything else that changes the message. For a gateway
passing mail for `example.com` to its hosted provider:

```elixir
"example.com" =>
  {FeatherAdapters.Delivery.SMTPForward,
   server: "example-com.mail.protection.outlook.com",
   port: 25,
   tls: :always,
   transformers: [
     {FeatherAdapters.Transformers.HeaderSanitizer,
      headers: ~w(authentication-results x-spam-status x-spam-flag x-spam-score)},
     {FeatherAdapters.Transformers.AuthenticationResults,
      authserv_id: "gateway.example.com"},
     {FeatherAdapters.Transformers.ARCSealer,
      authserv_id: "gateway.example.com",
      domain: "gateway.example.com",
      selector: "arc",
      private_key: "/etc/feather/dkim/arc.pem"}
   ]}
```

`config/examples/arc_gateway.exs` is the complete pipeline: relay
control, the checks on arrival, and this route. See the
[ARCSealer reference](../adapters/transformers/arc_sealer.md) for every
option.

The receiving provider decides whether to trust your seal. Microsoft 365
only uses ARC results from sealers its admin lists as *trusted ARC
sealers*; add your sealing domain (`gateway.example.com` above) there.

### What the sealer writes

```
ARC-Seal: a=rsa-sha256;
	b=...;
	cv=none; d=gateway.example.com; i=1; s=arc; t=1796794649
ARC-Message-Signature: a=rsa-sha256;
	b=...;
	bh=...; c=relaxed/relaxed; d=gateway.example.com;
	h=from:subject:date:to:message-id:mime-version:content-type:dkim-signature:from;
	i=1; s=arc; t=1796794649
ARC-Authentication-Results: i=1; gateway.example.com;
	spf=pass smtp.mailfrom=example.org;
	dkim=pass header.d=example.org header.s=sel1;
	arc=none;
	dmarc=pass header.from=example.org
```

- The AAR is the same text as the `Authentication-Results:` header
  Feather adds, built from `meta[:auth_results]`.
- `cv=` is the status of the chain that arrived: `none` if there was
  none, `pass`, or `fail`. A message whose newest seal already says
  `cv=fail` is not sealed again: a broken chain is never continued.
- The AMS signs any `DKIM-Signature` fields, and never
  `Authentication-Results` or ARC fields.

### 4. Check it works

Send a test message through the sealing route to a mailbox at a
provider that reports ARC (Gmail does), and open the original message:

- Your `ARC-Seal` should be there with `d=gateway.example.com`.
- The provider's own `ARC-Authentication-Results` or
  `Authentication-Results` should report `arc=pass`.

If it reports `arc=fail`, the usual causes are:

| Symptom | Cause |
|---|---|
| No `ARC-*` fields from you | The sealer is not on the route that sent the message, or its key could not be read (see the log line `ARC: not sealing with ...`). |
| Seal fails with "no key" | The TXT record is missing, under the wrong selector or domain, or not yet propagated. |
| Message signature fails | Something changed the message after sealing: move `ARCSealer` to the end of `:transformers`. |
| Earlier sets fail | An earlier hop (often your own border MTA's `HeaderSanitizer`) stripped or changed `ARC-*` fields. |

---

## Reference

- `Feather.ARC` — `verify/2` and `seal/2`
- `FeatherAdapters.AuthResults.ARC` — the verifying adapter
- `FeatherAdapters.Transformers.ARCSealer` — the sealing transformer
- `FeatherAdapters.AuthResults.payload/2` — the shared rendering of results
- RFC 8617 (ARC), RFC 8601 (Authentication-Results)
