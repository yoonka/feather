# Feather as an inbound gateway that seals with ARC (RFC 8617).
#
# Feather accepts mail for a domain whose mailboxes live elsewhere (a
# hosted provider such as Microsoft 365 or Google Workspace), checks it,
# may change it (spam headers), and passes it on. The provider then sees
# Feather's IP instead of the sender's, so SPF fails; any change breaks
# the sender's DKIM signature, so DMARC fails too.
#
# The ARC Set Feather adds records the results it found on arrival and
# signs the message as it leaves. A provider that trusts this gateway's
# seal (Microsoft 365 calls these "trusted ARC sealers") can rely on
# those results instead.
#
# Walkthrough: guides/how_to/set_up_arc.md.
#
# Keys: the ARC key is published like a DKIM key, at
#   arc._domainkey.gateway.example.com
# Print the TXT record value with:
#   mix run --no-start -e 'File.read!("/etc/feather/dkim/arc.pem") |> Feather.DKIM.Key.load_private() |> elem(1) |> Feather.DKIM.Key.record() |> IO.puts()'

authserv_id = System.get_env("FEATHER_AUTHSERV_ID") || "gateway.example.com"
protected_domain = System.get_env("FEATHER_DOMAIN") || "example.com"

pipeline = [
  {FeatherAdapters.Logging.MailLogger,
   backends: [:console], level: :info, log_from: true, log_rcpt: true},

  # Accept mail for the protected domain only: never an open relay.
  {FeatherAdapters.Access.RelayControl, local_domains: [protected_domain], trusted_ips: []},

  # Checks on arrival. Each records a result on meta[:auth_results];
  # AuthResults.ARC also keeps the incoming chain on meta[:arc], which the
  # sealer uses for cv=. ARC goes before DMARC.
  {FeatherAdapters.AuthResults.SPF, on_fail: :pass_through},
  {FeatherAdapters.AuthResults.DKIM, on_fail: :pass_through},
  {FeatherAdapters.AuthResults.ARC, []},
  {FeatherAdapters.AuthResults.DMARC, on_fail: :pass_through},

  {FeatherAdapters.Routing.ByDomain,
   routes: %{
     protected_domain =>
       {FeatherAdapters.Delivery.SMTPForward,
        # The provider's inbound host for the protected domain.
        server: "example-com.mail.protection.outlook.com",
        port: 25,
        tls: :always,
        transformers: [
          # 1. Drop forged verdicts, but KEEP incoming ARC-* fields: they
          #    are signed evidence, and stripping them breaks the chain.
          {FeatherAdapters.Transformers.HeaderSanitizer,
           headers: ~w(authentication-results x-spam-status x-spam-flag x-spam-score)},

          # 2. Our own verdict, for the provider and the mailbox.
          {FeatherAdapters.Transformers.AuthenticationResults, authserv_id: authserv_id},

          # 3. Seal LAST: the ARC-Message-Signature covers the message as
          #    it leaves, so nothing may change it afterwards. The AAR holds
          #    the same results as step 2.
          {FeatherAdapters.Transformers.ARCSealer,
           authserv_id: authserv_id,
           domain: "gateway.example.com",
           selector: "arc",
           private_key: "/etc/feather/dkim/arc.pem"}
        ]},
     :default => {FeatherAdapters.Delivery.SimpleRejectDelivery, []}
   }}
]

_ = pipeline
