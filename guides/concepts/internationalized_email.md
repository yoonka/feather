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
* The **local part** (before the `@`) keeps its characters and case: only
  the receiving domain may interpret it. The SMTP library removes the
  quotes around a quoted one (see below). An address with control
  characters, C1 controls or Unicode line separators is refused.

As a result, adapters only ever see ASCII domains. Splitting at `@`, DNS
lookups and domain comparisons work without knowing about IDNA.

A domain that IDNA 2008 does not allow is refused right away: `553 5.1.7`
for the sender and `553 5.1.3` for a recipient. Examples are symbols and
emoji, like `😀.com`. IDNA 2008 also keeps `ß` distinct, so `faß.de` and
`fass.de` are different domains. ASCII labels are only lowercased, so
names in use today, like `ex_ample.com` or `ex_ample.рф`, still work.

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

**Alias maps** (`Simple.AliasResolver`, `AliasResolverWithSRS` and the
file-based resolver) are converted as well, keys and targets: the domain
becomes lowercase ASCII and the local part stays as written. A key
`info@Example.com` or `info@пример.рф` matches the recipient the session
handed over.

**Regular expressions can't be converted.** `SimpleAccess`'s `:allowed`,
`RegexList`, `MatchRcptTo`, `MatchSender` and `SpamFilters.Rules` match
against the envelope as the adapters see it: the domain is always
lowercase ASCII. Write `@xn--e1afmkfd\.xn--p1ai$`, not `@пример\.рф$`, and
no upper-case letters in the domain part.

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

When the next server doesn't offer SMTPUTF8, only the recipients that
need it fail: with an ASCII sender, the ASCII recipients of the same
transaction are still delivered. A non-ASCII sender fails them all.

A message with UTF-8 headers, such as a raw UTF-8 `Subject:`, and an
ASCII envelope is sent without `SMTPUTF8`, as before, whether the server
offers it or not: many servers accept it, and mail clients commonly send
it. Set `smtputf8_headers: true` on the delivery adapter to send the
parameter for such mail when the server offers it, as RFC 6531 asks. A
relay further on may then refuse to pass it to a server without
SMTPUTF8, which is why it is off by default.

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
