domain = System.get_env("FEATHER_DOMAIN") || "localhost"

tls_key_path = System.get_env("FEATHER_TLS_KEY_PATH") || "/etc/feather/tls.key"
tls_cert_path = System.get_env("FEATHER_TLS_CERT_PATH") || "/etc/feather/tls.cert"

# Mail submission on port 587: clients connect in clear text and must
# switch to TLS with STARTTLS (tls: :always) before AUTH is offered and
# before MAIL is accepted.
#
# The sessionoptions :tls values, on a protocol: :tcp listener:
#   :always       STARTTLS offered and required (submission, port 587)
#   :if_available STARTTLS offered; mail in clear text accepted too, AUTH
#                 only after STARTTLS (relay between servers, port 25)
#   :never        no STARTTLS and no AUTH
#
# For implicit TLS on port 465 (RFC 8314), use port: 465 and
# protocol: :ssl. The connection is TLS from the first byte, AUTH is
# offered at once, and the listener takes its certificate from the same
# tls_options below.
#
# log_level: :info  # Elixir logger level; also FEATHER_LOG_LEVEL (default :info)
#
# validate_pipeline: true  # Check pipeline.exs before using it (default false):
#   a module that does not exist, a transformer the adapter would ignore,
#   or a malformed route stops Feather at startup with a list of every
#   problem, and makes a hot reload keep the running pipeline. Without
#   it, such mistakes are skipped silently on every message. See
#   Feather.PipelineValidator.
server =
  [
    name: "Feather MTA Server",
    address: {0, 0, 0, 0},
    port: 587,
    protocol: :tcp,
    domain: domain,
    # Retry temporarily failed deliveries; see guides/concepts/mail_queue.md.
    # Leave out to report every delivery failure with a DSN right away.
    mail_queue: [
      dir: "/var/spool/feather/queue",
      window: :timer.minutes(15),
      retry_interval: :timer.minutes(45),
      max_retry_interval: :timer.hours(3),
      max_age: :timer.hours(5 * 24),
      retry_concurrency: 10
    ],
    sessionoptions: [
      tls: :always,
      tls_options: [
        keyfile: tls_key_path,
        certfile: tls_cert_path,
        verify: :verify_none,
        cacerts: :public_key.cacerts_get()
      ]
    ]
  ]
