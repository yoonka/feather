# MX Delivery

The `MXDelivery` adapter delivers email directly to external domains by performing **MX record lookups** and connecting to the destination servers via SMTP.

This adapter allows FeatherMail to function as a full outbound Mail Transfer Agent (MTA), handling direct internet delivery.

- See the [`FeatherAdapters.Delivery.MXDelivery`](`FeatherAdapters.Delivery.MXDelivery`) module for details.
---

## What it does

- For each recipient domain:
  - Performs DNS MX record lookup.
  - Retrieves list of destination mail servers (sorted by priority).
  - Connects directly to the remote server using SMTP.
- Supports TLS configuration for secure delivery.

---

## Use Cases

- Direct outbound delivery to remote domains (Gmail, Outlook, etc.)
- Running FeatherMail as a full internet-facing MTA 
- Relaying outbound mail directly to recipients without upstream smarthosts

---

## Configuration Options

| Option | Description | Default |
|--------|-------------|---------|
| `:domain` | HELO domain FeatherMail uses when identifying itself | `"localhost"` |
| `:tls_options` | TLS options for outbound connections (passed to `:gen_smtp_client`) | `[]` |

Example configuration:

```elixir
{FeatherAdapters.Delivery.MXDelivery,
 domain: "mail.example.com",
 tls_options: [
   verify: :verify_peer,
   cacertfile: "/etc/ssl/certs/ca-bundle.crt"
 ]}
```

---

## Delivery Flow

1️⃣ Collect all recipients.  
2️⃣ Group recipients by domain.  
3️⃣ For each domain:
  - Perform MX lookup.
  - Try the MX hosts by preference, and each host's addresses IPv4 first.
  - Deliver message to all recipients at that domain via a single SMTP connection.
4️⃣ If any delivery fails, the session is halted.

---

## MX Lookup

- Lookups go through `Feather.DNS`, which caches answers, negative ones
  included (RFC 2308).
- MX records are tried by preference; equal preferences in random order.
- A domain without MX records is delivered to its own address (implicit
  MX). A domain with MX records never is, even when every MX fails.
- A null MX (RFC 7505) fails permanently:

```
556 5.1.10 Domain example.com accepts no mail (null MX)
```

- Each MX host's IPv4 addresses are tried first, then its IPv6 ones.

---

## SMTP Behavior

- Connects to remote server on port `25`.
- Uses `:gen_smtp_client` for sending.
- Uses `TLS: :always` by default to initiate secure connections.
- You can customize TLS options via `:tls_options`.

---

## Error Handling

- Any failed delivery (e.g. DNS failure, SMTP error, TLS handshake failure) will halt the pipeline.
- Errors are logged and returned in the SMTP rejection reason.

Example failure response:

```
451 4.4.1 Could not deliver to remote: {:dns_lookup_failed}
```

---

## Advantages

- Standards-compliant internet delivery
- Fully autonomous outbound relaying
- Native MX grouping for delivery efficiency
- TLS-secured connections supported

---

> The `MXDelivery` adapter allows FeatherMail to serve as a full-fledged outbound mail server, performing direct delivery to remote domains via MX-based routing.

