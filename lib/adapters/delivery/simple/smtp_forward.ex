defmodule FeatherAdapters.Delivery.SMTPForward do
  @moduledoc """
  Forwards incoming messages to an external SMTP server.

  This adapter is useful when FeatherMail is acting as a relay or edge processor
  and you want to delegate actual mail delivery to another SMTP server.

  It supports TLS, SMTP authentication, and integrates seamlessly with
  FeatherMail transformers for preprocessing or metadata manipulation.

  ## Options

    - `:server` (**required**) — the hostname or IP address of the target SMTP server.
    - `:port` (optional, default: `25`) — port number to connect to.
    - `:tls` (optional, default: `:always`) — STARTTLS mode, passed to
      `:gen_smtp_client`.
      - `:always` — STARTTLS is required; delivery fails if the server does
        not offer it or the handshake fails (default).
      - `:if_available` — STARTTLS when the server offers it, otherwise clear
        text.
      - `:never` — disable TLS entirely (not recommended).

      `:optional`, which earlier versions of this documentation named, is
      taken as `:if_available` (gen_smtp itself would read it as "no TLS").
    - `:tls_options` (optional) — a list of options passed to `:gen_smtp`'s TLS configuration.
      Default includes:
        - `verify: :verify_peer`
        - `cacerts: :public_key.cacerts_get()`
    - `:username` and `:password` (optional) — if set, enables SMTP AUTH using the provided credentials.
    - `:unreachable_ttl` (optional, default: `300`) — seconds to skip the
      server after it could not be reached (see
      `Feather.Utils.UnreachableHosts`).
    - `:smtputf8_headers` (optional, default: `false`) — also send the
      `SMTPUTF8` parameter when only the headers hold UTF-8 (the envelope
      is ASCII) and the next server offers it. RFC 6531 asks for it, but
      a relay further on may then refuse to pass the message to a server
      without SMTPUTF8; without it, such mail goes as plain 8-bit mail.

  ## Example

      {FeatherAdapters.Delivery.SMTPForward,
       server: "smtp.mailprovider.com",
       port: 587,
       tls: :always,
       username: "mailer@yourdomain.com",
       password: System.get_env("SMTP_PASSWORD")}

  ## Transformer Support

  Like all transformable delivery adapters, you can plug in transformers to manipulate the metadata
  before sending. For example, to resolve aliases before forwarding:

      {FeatherAdapters.Delivery.SMTPForward,
       server: "smtp.relay.example",
       transformers: [
         {FeatherAdapters.Transformers.Simple.AliasResolver,
          aliases: %{"team@localhost" => ["alice@remote", "bob@remote"]}}
       ]}

  ## Errors

  If the server refuses some recipients, the message is still sent to the
  ones it accepted, and only the refused ones fail, each with the server's
  reply: a `5xx` is reported to the sender, a `4xx` is retried. If the
  whole delivery fails (server unreachable, sender or message refused),
  every recipient fails with the same reply.

  ## Notes

  - Uses `FeatherAdapters.Delivery.Remote.send/3` for delivery.
  - Performs basic deduplication and auth detection (AUTH is `:always` if both `:username` and `:password` are provided).

  """

  @behaviour FeatherAdapters.Adapter
  use FeatherAdapters.Transformers.Transformable
  alias FeatherAdapters.Delivery.Remote
  require Logger

  @impl true
  def init_session(opts) do
    %{
      opts:
        opts
        |> Keyword.put_new(:port, 25)
        |> Keyword.update(:tls, :always, &client_tls_mode/1)
        |> Keyword.put_new_lazy(:tls_options, fn ->
          [verify: :verify_peer, cacerts: :public_key.cacerts_get()]
        end)
        |> Feather.Secret.wrap_opts()
    }
  end

  # gen_smtp_client knows :always, :if_available and :never, and any other
  # value means no TLS at all. :optional was documented here before, so a
  # config that follows the old documentation keeps its opportunistic TLS.
  defp client_tls_mode(:optional), do: :if_available
  defp client_tls_mode(mode), do: mode

  @impl true
  def deliver(raw, %{from: from, to: rcpts} = meta, %{opts: opts} = state) do
    options = [
      relay: to_charlist(Keyword.fetch!(opts, :server)),
      port: opts[:port],
      tls: opts[:tls],
      username: opts[:username] && to_charlist(opts[:username]),
      password: opts[:password] && opts[:password] |> Feather.Secret.reveal() |> to_charlist(),
      auth: if(opts[:username] && opts[:password], do: :always, else: :never),
      tls_options: opts[:tls_options]
    ]

    case Remote.send({from, rcpts, raw}, options,
           unreachable_ttl: opts[:unreachable_ttl] || 300,
           smtputf8_headers: Keyword.get(opts, :smtputf8_headers, false)
         ) do
      :ok ->
        {:ok, meta, state}

      {:error, reason} ->
        {:halt, {:forwarding_failed, reason}, state}

      # The server refused some recipients: the others got the message.
      {:failed_recipients, failures} ->
        replies = Enum.map(failures, fn {rcpt, reason} -> {rcpt, Remote.format_error(reason)} end)
        {:halt, {:failed_recipients, replies}, state}
    end
  end

  @impl true
  def format_reason({:failed_recipients, failures}),
    do: FeatherAdapters.Adapter.format_failures(failures)

  def format_reason({:forwarding_failed, reason}), do: Remote.format_error(reason)
end
