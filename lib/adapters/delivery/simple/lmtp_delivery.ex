defmodule FeatherAdapters.Delivery.LMTPDelivery do
  @moduledoc """
  A delivery adapter that sends email using the **LMTP (Local Mail Transfer Protocol)**,
  commonly used to deliver mail directly to a local MDA (e.g., Dovecot or similar systems).

  This adapter supports delivery over both **UNIX sockets** and **TCP**,
  with optional SSL for secure TCP delivery.

  ## Use Cases

  - Delivering email into **Dovecot** or other LMTP-compatible systems.
  - Integrating FeatherMail with a local mail store via UNIX sockets.
  - Secure delivery to a remote LMTP server with SSL.

  ## Behavior

  - Sends commands over LMTP using a simple socket-based client.
  - Defaults to UNIX socket if `:socket_path` is provided; otherwise falls back to TCP.
  - Handles TLS via `:ssl.connect/4` when `:ssl` is enabled.
  - Reads LMTP responses and stops on any error.

  ## Options

    - `:socket_path` — path to a UNIX LMTP socket. **If provided, takes precedence** over host/port.
    - `:host` — target LMTP host (default: `"127.0.0.1"`).
    - `:port` — target LMTP port (default: `2424`).
    - `:ssl` — whether to use SSL/TLS for TCP connections (default: `false`).
    - `:ssl_opts` — additional options passed to `:ssl.connect/4`.
    - `:smtputf8_headers` (optional, default: `false`) — also send the
      `SMTPUTF8` parameter when only the headers hold UTF-8 (the envelope
      is ASCII) and the next server offers it. RFC 6531 asks for it, but
      a relay further on may then refuse to pass the message to a server
      without SMTPUTF8; without it, such mail goes as plain 8-bit mail.
      Example:
        ```elixir
        [
          verify: :verify_peer,
          cacerts: :public_key.cacerts_get()
        ]
        ```

  ## Example

  ### UNIX socket (Dovecot)

      {FeatherAdapters.Delivery.LMTPDelivery,
       socket_path: "/var/run/dovecot/lmtp"}

  ### TCP + SSL

      {FeatherAdapters.Delivery.LMTPDelivery,
       host: "localhost",
       port: 2424,
       ssl: true,
       ssl_opts: [
         verify: :verify_none
       ]}

  ## Protocol

  This adapter issues the following LMTP commands:
  ```
    LHLO feathermail.local
    MAIL FROM:<...>
    RCPT TO:<...> (repeated for each recipient)
    DATA
    (RFC822 body)
    .
    QUIT
  ```


  All responses are expected to start with `2xx` or `3xx`. Any other response halts delivery.

  ## Errors

  If delivery fails at any step, the pipeline halts with
  `{:lmtp_failed, server, reason}`, where `reason` is the LMTP server's
  reply or the connection error. It formats as:

    - a `550` when the server rejected the message permanently (`5xx`);
    - a `451` when it failed temporarily (`4xx`), or could not be reached
      at all (refused, timed out, socket missing), so the message is
      queued and retried when a mail queue is configured (see
      `Feather.Delivery`) instead of bounced.

  ## Notes

  - Delivery is synchronous and blocking.
  - Recipients are processed sequentially within the LMTP session.
  - The adapter does not yet support per-recipient status codes (though LMTP permits this).
  """

  @behaviour FeatherAdapters.Adapter
  @recipient_delimiter "+"

  alias Feather.Logger
  alias FeatherAdapters.Delivery.Remote
  use FeatherAdapters.Transformers.Transformable

  @impl true
  def init_session(opts) do
    cond do
      opts[:socket_path] ->
        %{
          mode: :unix,
          path: opts[:socket_path],
          smtputf8_headers: Keyword.get(opts, :smtputf8_headers, false)
        }

      true ->
        %{
          mode: :tcp,
          host: Keyword.get(opts, :host, "127.0.0.1"),
          port: Keyword.get(opts, :port, 2424),
          ssl: Keyword.get(opts, :ssl, false),
          ssl_opts: Keyword.get(opts, :ssl_opts, verify: :verify_none),
          smtputf8_headers: Keyword.get(opts, :smtputf8_headers, false)
        }
    end
  end

  @impl true
  def mail(from, meta, state) do
    {:ok, Map.put(meta, :from, from), state}
  end

  @impl true
  def rcpt(to, meta, state) do
    rcpts = Map.get(meta, :rcpt_to, [])
    {:ok, Map.put(meta, :rcpt_to, [to | rcpts]), state}
  end

  @impl true
  def deliver(rfc822, %{from: from, to: recipients} = meta, state) do
    mailbox = Map.get(meta, :mailbox, "INBOX")

    case deliver_lmtp(from, Enum.reverse(recipients), rfc822, state, mailbox: mailbox) do
      :ok ->
        {:ok, meta, state}

      {:error, reason} ->
        Logger.error("LMTP delivery failed: #{inspect(reason)}")
        {:halt, {:lmtp_failed, server(state), reason}, state}
    end
  end

  @impl true
  def terminate(_reason, _meta, _state), do: :ok

  @impl true
  def format_reason({:lmtp_failed, _server, {:smtputf8_unsupported, _} = reason}),
    do: Remote.format_error(reason)

  def format_reason({:lmtp_failed, server, reply}) when is_binary(reply),
    do: Remote.from_reply(server, reply)

  # Refused, timed out, closed, socket missing: the MDA is down for now.
  def format_reason({:lmtp_failed, server, reason}), do: Remote.unavailable(server, reason)

  def format_reason(reason), do: Remote.format_error(reason)

  defp server(%{mode: :unix, path: path}), do: path
  defp server(%{host: host}), do: host

  defp deliver_lmtp(from, rcpts, raw, state, opts) do
    mailbox = Keyword.get(opts, :mailbox, "INBOX")

    with {:ok, socket} <- connect(state) do
      utf8_opts = [smtputf8_headers: Map.get(state, :smtputf8_headers, false)]
      # Two spellings of one recipient (alice@Local.Test, alice@local.test.)
      # are one address once normalized: one RCPT for it.
      result = transaction(socket, from, Enum.uniq(rcpts), raw, mailbox, server(state), utf8_opts)
      close_socket(socket, state)
      result
    end
  end

  defp transaction(socket, from, rcpts, raw, mailbox, server, utf8_opts) do
    with :ok <- read_lmtp_ok(socket),
         {:ok, lhlo} <- lhlo(socket),
         {:ok, parameters} <- mail_parameters(from, rcpts, raw, lhlo, server, utf8_opts),
         :ok <- send_cmd(socket, "MAIL FROM:<#{from}>#{parameters}"),
         :ok <-
           Enum.reduce_while(rcpts, :ok, fn rcpt, _acc ->
             case send_cmd(socket, "RCPT TO:<#{rcpt |> rewrite_recipient(mailbox)}>") do
               :ok -> {:cont, :ok}
               {:error, err} -> {:halt, {:error, err}}
             end
           end),
         :ok <- send_cmd(socket, "DATA"),
         :ok <- socket_send(socket, raw <> "\r\n.\r\n"),
         :ok <- read_lmtp_ok(socket) do
      _ = send_cmd(socket, "QUIT")
      :ok
    end
  end

  defp rewrite_recipient(address, mailbox) do
    case Feather.Address.split(address) do
      {local_part, nil} -> "#{local_part}#{@recipient_delimiter}#{mailbox}"
      {local_part, domain} -> "#{local_part}#{@recipient_delimiter}#{mailbox}@#{domain}"
    end
  end

  # The whole LHLO reply, for the extensions it lists. It may span several
  # reads; the last line has a space after the code.
  defp lhlo(socket) do
    with :ok <- socket_send(socket, "LHLO feathermail.local\r\n"),
         do: read_reply(socket, "")
  end

  defp read_reply(socket, acc) do
    recv =
      if is_tuple(socket) and elem(socket, 0) == :sslsocket,
        do: :ssl.recv(socket, 0, 3000),
        else: :gen_tcp.recv(socket, 0, 3000)

    with {:ok, data} <- recv do
      reply = acc <> data

      cond do
        not Regex.match?(~r/(?:\A|\n)\d{3}(?: [^\n]*|\r?)\n\z/, reply) -> read_reply(socket, reply)
        String.starts_with?(reply, "2") -> {:ok, reply}
        true -> {:error, reply}
      end
    end
  end

  # All or nothing: an LMTP transaction delivers to the local mailboxes in
  # one go. "250-SMTPUTF8=1" doesn't count, as for SMTP.
  defp mail_parameters(from, rcpts, raw, lhlo, server, opts) do
    offered? = Regex.match?(~r/^250[- ]SMTPUTF8\r?$/mi, lhlo)

    case Feather.Address.mail_parameters(from, rcpts, raw, offered?, opts) do
      {:ok, parameters, _rcpts, []} -> {:ok, parameters}
      _ -> {:error, {:smtputf8_unsupported, server}}
    end
  end

  defp connect(%{mode: :unix, path: path}) do
    :gen_tcp.connect({:local, path}, 0, [:binary, packet: :raw, active: false])
  end

  defp connect(%{mode: :tcp, host: host, port: port, ssl: true, ssl_opts: user_opts}) do
    default_opts = [
      :binary,
      packet: :raw,
      active: false
    ]

    :ssl.connect(String.to_charlist(host), port, default_opts ++ user_opts, 10000)
  end

  defp connect(%{mode: :tcp, host: host, port: port, ssl: false}) do
    :gen_tcp.connect(String.to_charlist(host), port, [:binary, packet: :raw, active: false])
  end

  defp send_cmd(socket, line) do
    case socket_send(socket, line <> "\r\n") do
      :ok -> read_lmtp_ok(socket)
      error -> error
    end
  end

  defp socket_send(socket, data) when is_tuple(socket) and elem(socket, 0) == :sslsocket do
    :ssl.send(socket, data)
  end

  defp socket_send(socket, data) do
    :gen_tcp.send(socket, data)
  end

  defp read_lmtp_ok(socket) when is_tuple(socket) and elem(socket, 0) == :sslsocket do
    read_lmtp_ok_ssl(socket)
  end

  defp read_lmtp_ok(socket), do: read_lmtp_ok_tcp(socket)

  defp read_lmtp_ok_ssl(socket) do
    case :ssl.recv(socket, 0, 3000) do
      {:ok, resp} -> parse_lmtp_response(resp)
      {:error, reason} -> {:error, reason}
    end
  end

  defp read_lmtp_ok_tcp(socket) do
    case :gen_tcp.recv(socket, 0, 3000) do
      {:ok, resp} -> parse_lmtp_response(resp)
      {:error, reason} -> {:error, reason}
    end
  end

  defp parse_lmtp_response(resp) do
    case String.first(resp) do
      "2" -> :ok
      "3" -> :ok
      _ -> {:error, resp}
    end
  end

  defp close_socket(socket, _) when is_tuple(socket) and elem(socket, 0) == :sslsocket do
    :ssl.close(socket)
  end

  defp close_socket(socket, _) do
    :gen_tcp.close(socket)
  end
end
