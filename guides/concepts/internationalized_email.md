# Internationalized Email

Feather accepts and passes on email addresses in any script, such as
`иван@пример.рф` or `用户@例子.广告`. This follows SMTPUTF8 (RFC 6531),
UTF-8 headers (RFC 6532) and IDNA 2008 (RFC 5890–5894). It needs no
configuration.

## Two spellings of a domain

An internationalized domain has a Unicode spelling (`пример.рф`) and an
ASCII one (`xn--e1afmkfd.xn--p1ai`). They name the same domain, and DNS
only knows the ASCII one.

Feather converts each envelope address as it arrives (`MAIL FROM` and
`RCPT TO`):

* The **domain** becomes lowercase ASCII. `Иван@Пример.РФ` reaches the
  adapters as `Иван@xn--e1afmkfd.xn--p1ai`.
* The **local part** (before the `@`) is not changed. Only the
  receiving domain may interpret it.

As a result, adapters only ever see ASCII domains. Splitting at `@`, DNS
lookups and domain comparisons work without knowing about IDNA.

A domain that IDNA 2008 does not allow is refused right away: `553 5.1.7`
for the sender and `553 5.1.3` for a recipient. Examples are symbols and
emoji, like `😀.com`. IDNA 2008 also keeps `ß` distinct, so `faß.de` and
`fass.de` are different domains. ASCII domains are only lowercased, so
names in use today, like `ex_ample.com`, still work.

An address with more than one `@` is refused with the same replies. The
SMTP library removes the quotes of a quoted local part (`"a@b"@example.com`)
before Feather sees the address, so Feather can't tell it from an attempt
to relay through it.

## Domains in configuration

Domains in adapter options can be written either way. Examples are
`RelayControl`'s `:local_domains`, `ByDomain`'s `:routes`,
`SenderDomainValidator`'s `:allowed_domains`, the SRS domains, and the
domains and addresses of the backscatter guards and sender validation. Feather converts them the same way:

```elixir
{FeatherAdapters.Access.RelayControl, local_domains: ["пример.рф", "example.com"]}
```

The From domain read from a message header is converted too, before the
DMARC lookup and alignment (RFC 8616).

## Sending

A message needs SMTPUTF8 when an envelope address holds non-ASCII
characters, as a UTF-8 local part does. Non-ASCII in the body alone does
not need it.

The delivery adapters (`MXDelivery`, `SMTPForward`, `LMTPDelivery`)
handle such a message as follows:

* If the next server lists `SMTPUTF8` in its EHLO/LHLO reply, they send
  `MAIL FROM:<...> SMTPUTF8`.
* If it doesn't, the message fails permanently with
  `553 5.6.7 ... does not support SMTPUTF8`, and the sender gets a
  bounce. RFC 6531 doesn't allow passing such a message on in ASCII.
  `MXDelivery` tries the domain's other MX hosts first.

A message with UTF-8 headers, such as a raw UTF-8 `Subject:`, and an
ASCII envelope is sent with `SMTPUTF8` when the server offers it. When
it doesn't, the message is sent anyway: many servers accept it, and mail
clients commonly send it.

A message whose only non-ASCII is in a domain needs no SMTPUTF8, because
Feather sends that domain in ASCII. It goes to any server.

For local delivery over LMTP, check that the MDA advertises `SMTPUTF8`
in its LHLO reply. Otherwise, mail to UTF-8 local parts is refused.

## Trace headers

The `Received:` field of a transaction with a non-ASCII envelope address
says `with UTF8SMTP`. With TLS and authentication it becomes
`UTF8SMTPS`, `UTF8SMTPA` or `UTF8SMTPSA` (RFC 6531 §3.7.3).

## Not covered yet

* Bounces for UTF-8 mail use the standard report format. RFC 6533's
  `message/global-delivery-status` and its `utf-8` address type are not
  used yet.
* Feather can't tell whether a client's `MAIL FROM` carried the
  `SMTPUTF8` parameter, so it doesn't refuse a UTF-8 address sent
  without it.
