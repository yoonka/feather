defmodule Feather.Session do
  @behaviour :gen_smtp_server_session
  require Logger

  @impl true
  def init(hostname, session_count, ip, opts) do
    server = Application.get_env(:feather, :smtp_server)
    name = server[:name]
    banner = ["#{hostname} #{name} ready #{session_count}"]
    options = server[:sessionoptions]

    pipeline =
      Feather.PipelineManager.get_pipeline()
      |> Enum.map(fn {mod, adapter_opts} ->
        merged_opts = Keyword.merge(adapter_opts, opts)
        {mod, mod.init_session(merged_opts)}
      end)

    state = %{
      hostname: hostname,
      pipeline: pipeline,
      meta: %{ip: ip},
      opts: options,
      # Tracks whether a MAIL FROM has been accepted in the current
      # transaction. Used to enforce RFC 5321 §4.3.2 command ordering for
      # RCPT — see handle_RCPT/2.
      mail_from?: false,
      # Recorded for the Received: trace header (RFC 5321 §4.4, RFC 3848).
      esmtp?: false,
      authenticated?: false,
      # A listener with protocol: :ssl (implicit TLS, port 465) is encrypted
      # from the first byte; on protocol: :tcp, only STARTTLS makes it so.
      tls_active: server[:protocol] == :ssl
    }

    schedule_session_deadline(options)

    {:ok, banner, state}
  end

  @impl true
  def handle_EHLO(domain, extensions, state) do
    opts = state.opts || %{}
    tls_mode = opts[:tls]
    tls_active? = Map.get(state, :tls_active, false)
    # 10MB default
    max_size = opts[:max_size] || 10_485_760

    # Base extensions available in all modes
    smtp_extensions = [
      {~c"SIZE", ~c"#{max_size}"},
      {~c"PIPELINING", true},
      {~c"8BITMIME", true},
      {~c"ENHANCEDSTATUSCODES", true}
    ]

    # Only advertise AUTH on an encrypted connection: after STARTTLS, or from
    # the start on an implicit TLS listener (protocol: :ssl, see init/4). The
    # :tls option never stands in for an encrypted socket: on protocol: :tcp,
    # tls: :always used to offer AUTH in clear text.
    # Advertised mechanisms are derived from the pipeline: surfaced when an
    # adapter implements auth/3.
    smtp_extensions =
      if tls_active? do
        case auth_mechanisms(state) do
          "" -> smtp_extensions
          mechs -> [{~c"AUTH", String.to_charlist(mechs)} | smtp_extensions]
        end
      else
        smtp_extensions
      end

    # Advertise STARTTLS while the connection is in clear text and the :tls
    # option allows it: :if_available (opportunistic, e.g. port 25) or
    # :always (required, e.g. port 587; MAIL is refused until then, see
    # handle_MAIL/2).
    smtp_extensions =
      if tls_mode in [:if_available, :always] and not tls_active? do
        [{~c"STARTTLS", true} | smtp_extensions]
      else
        smtp_extensions
      end

    # Allow adapters to modify extensions via ehlo/3 callback
    meta =
      state.meta
      |> Map.put(:extensions, smtp_extensions)
      |> Map.put(:helo, domain)

    state_with_exts = state |> Map.put(:meta, meta) |> Map.put(:esmtp?, true)

    case step(:ehlo, smtp_extensions, state_with_exts) do
      {:ok, %{meta: meta} = updated_state} ->
        final_extensions = Map.get(meta, :extensions, smtp_extensions)
        clean_meta = Map.delete(meta, :extensions)

        # gen_smtp passes its built-in SIZE, 8BITMIME and PIPELINING; ours
        # carry the configured values, so each keyword is advertised once.
        # An accepted EHLO resets the transaction in gen_smtp (RFC 5321 §4.1.4).
        {:ok, merge_extensions(final_extensions, extensions),
         %{updated_state | meta: clean_meta, mail_from?: false}}

      {:error, reason, failed_state} ->
        {:error, reason, failed_state}
    end
  end

  @impl true
  def handle_HELO(domain, state) do
    state = %{state | meta: Map.put(state.meta, :helo, domain)} |> Map.put(:esmtp?, false)

    # An accepted HELO resets the transaction in gen_smtp (RFC 5321 §4.1.4).
    case step(:helo, domain, state) do
      {:ok, new_state} -> {:ok, %{new_state | mail_from?: false}}
      error -> error
    end
  end

  @impl true
  def handle_AUTH(_type, username, password, state) do
    case run_step(:auth, {username, password}, state) do
      {:ok, new_state} ->
        notify_auth_result(:ok, {username, password}, new_state)
        {:ok, Map.put(new_state, :authenticated?, true)}

      {:halt, mod, reason, new_state} ->
        reply = format_reason({mod, reason})
        log_auth_failure(username, mod, reason, reply, new_state)
        notify_auth_result(:error, {username, password}, new_state)
        {:error, reply, new_state}
    end
  end

  # The SMTP session answers every rejected AUTH with a fixed "535
  # Authentication failed." whatever the adapter returned, so the adapter's
  # reason is recorded here: it is the only place the cause of a failed login
  # is kept. Logged for every adapter that halts the auth phase (credential
  # checks, rate limiters, …). The password is never part of the line.
  defp log_auth_failure(username, mod, reason, reply, state) do
    Logger.warning(
      "[AUTH] Authentication failed: user=#{inspect(username)} " <>
        "ip=#{format_ip(state.meta[:ip])} adapter=#{inspect(mod)} " <>
        "reason=#{inspect(reason, limit: 50, printable_limit: 1024)} reply=#{inspect(reply)}"
    )
  end

  defp format_ip(ip) when is_tuple(ip) do
    case :inet.ntoa(ip) do
      {:error, _} -> inspect(ip)
      addr -> to_string(addr)
    end
  end

  defp format_ip(ip), do: inspect(ip)

  @impl true
  def handle_MAIL(from, state) do
    if starttls_required?(state) do
      # RFC 3207 §4: a server that requires TLS answers 530 until the client
      # has issued STARTTLS. RCPT and DATA need an accepted MAIL first, so
      # this covers the whole transaction.
      {:error, "530 5.7.0 Must issue a STARTTLS command first", state}
    else
      case Feather.Address.normalize(from) do
        {:ok, from} ->
          case step(:mail, from, state) do
            {:ok, new_state} -> {:ok, %{new_state | mail_from?: true}}
            {:error, _reply, _state} = err -> err
          end

        {:error, _} ->
          {:error, "553 5.1.7 Invalid sender address", state}
      end
    end
  end

  # tls: :always on a connection that is still in clear text.
  defp starttls_required?(state) do
    (state.opts || %{})[:tls] == :always and not Map.get(state, :tls_active, false)
  end

  @impl :gen_smtp_server_session
  def handle_MAIL_extension(_extension, _state) do
    :error
  end

  @impl true
  def handle_RCPT(to, state) do
    # RFC 5321 §4.3.2: RCPT must follow a successful MAIL FROM. gen_smtp only
    # rejects RCPT issued before HELO/EHLO (envelope == undefined); once EHLO
    # initializes the envelope record, its general RCPT clause never re-checks
    # whether MAIL was issued, so a RCPT-before-MAIL is wrongly accepted. We
    # enforce the sequencing here.
    if state.mail_from? do
      case Feather.Address.normalize(to) do
        {:ok, to} -> step(:rcpt, to, state)
        {:error, _} -> {:error, "553 5.1.3 Invalid recipient address", state}
      end
    else
      {:error, "503 5.5.1 Error: need MAIL command", state}
    end
  end

  @impl true
  def handle_RCPT_extension(_extension, _state) do
    :error
  end

  @impl true
  def handle_DATA(from, to, data, %{meta: meta} = state) do
    # gen_smtp hands back the envelope as the client sent it; MAIL and RCPT
    # already refused any address that does not normalize.
    from = canonical(from)
    to = Enum.map(to, &canonical/1)

    case validate_data(data, state) do
      {:ok, sanitized} ->
        # RFC 5321 §4.4: every hop MUST prepend its own Received: field. It
        # is stamped before the filters run so they see this hop too, and its
        # exact text is kept in meta so HeaderSanitizer can tell it apart from
        # Received: fields a client supplied.
        received = received_header(from, to, state)
        sanitized = received <> sanitized

        meta = Map.merge(meta, %{from: from, to: to, received_header: received})
        # End of transaction — gen_smtp resets its envelope after DATA, so
        # clear our MAIL FROM marker too (a new transaction must re-issue MAIL).
        delivery_state = %{state | meta: meta, mail_from?: false}
        hostname = state.hostname

        # Inspection/policy filters (logging, auth-results, spam scanning,
        # content checks) run SYNCHRONOUSLY here, before we accept. A halt
        # therefore becomes an inline 5xx on the DATA reply — we never accept
        # spam/policy-rejected mail and then bounce it (backscatter).
        case step(:data, sanitized, delivery_state) do
          {:error, reply, rejected_state} ->
            {:error, reply, rejected_state}

          {:ok, accepted_state} ->
            # RFC 5321 §6.1: the 250 makes us responsible for the message, so
            # it is spooled to disk first; if that fails, the client keeps it.
            case Feather.Delivery.accept(sanitized, accepted_state.meta) do
              {:ok, ticket} ->
                # Delivery (routing + transformers + handoff) runs
                # asynchronously: a *delivery* failure (not a policy
                # rejection) is retried or reported to the sender via DSN
                # (RFC 5321 §4.5.5 / RFC 3461 §4).
                Task.Supervisor.start_child(Feather.DeliverySupervisor, fn ->
                  result =
                    case run_step(:deliver, sanitized, accepted_state) do
                      {:ok, _} ->
                        Logger.info("[SESSION] Message delivered successfully from #{from}")
                        :ok

                      {:halt, mod, reason, failed_state} ->
                        Logger.warning(
                          "[SESSION] Delivery failed from #{from}: #{format_reason({mod, reason})}"
                        )

                        {:halt, mod, reason, failed_state.meta}
                    end

                  Feather.Delivery.complete(ticket, sanitized, hostname, result)
                end)

                {:ok, "2.0.0 OK: message queued for delivery", accepted_state}

              {:error, reply} ->
                {:error, reply, accepted_state}
            end
        end

      {:error, reason} ->
        {:error, reason, %{state | mail_from?: false}}
    end
  end

  # RFC 5321 §6.3: a message whose Received: count exceeds a large threshold
  # is assumed to be in a routing loop and is rejected. The RFC asks for a
  # threshold of at least 100.
  @default_max_received_headers 100

  defp validate_data(data, state) do
    with :ok <- check_hop_count(data, state), do: sanitize_headers(data)
  end

  defp check_hop_count(data, state) do
    max =
      case state.opts && state.opts[:max_received_headers] do
        n when is_integer(n) and n > 0 -> n
        _ -> @default_max_received_headers
      end

    if Feather.Utils.TraceHeader.count(data) >= max do
      {:error, "554 5.4.6 Routing loop detected: too many Received headers"}
    else
      :ok
    end
  end

  # Envelope addresses reach adapters in canonical form: the local part as
  # sent, the domain in lowercase ASCII (IDNA 2008 A-labels). See
  # Feather.Address.
  defp canonical(address) do
    case Feather.Address.normalize(address) do
      {:ok, canonical} -> canonical
      {:error, _} -> address
    end
  end

  defp received_header(from, to, state) do
    Feather.Utils.TraceHeader.build(%{
      helo: state.meta[:helo],
      ip: state.meta[:ip],
      hostname: state.hostname,
      protocol:
        Feather.Utils.TraceHeader.protocol(
          Map.get(state, :esmtp?, false),
          Map.get(state, :tls_active, false),
          Map.get(state, :authenticated?, false),
          Feather.Address.needs_smtputf8?([from | to])
        ),
      id: Feather.Utils.TraceHeader.new_id(),
      to: to
    })
  end

  # gen_smtp stores the return value of handle_RSET/1 and handle_STARTTLS/1
  # as the callback state as is, unlike the other callbacks, which return
  # {:ok, ...}. Both must therefore return the bare state: a wrapped one made
  # the next callback that matched on the map crash the session, and that
  # crash report printed the full session state to the log.
  @impl true
  def handle_RSET(state), do: %{state | mail_from?: false}

  @impl true
  def handle_STARTTLS(state) do
    # Mark TLS as active in state to control AUTH advertisement
    Map.put(state, :tls_active, true)
  end

  @impl true
  def handle_VRFY(_address, state), do: {:error, ~c"502 5.5.1 VRFY command disabled", state}

  # Verbs gen_smtp does not dispatch itself but that are part of SMTP (or a
  # registered extension). RFC 5321 §4.2.4 wants these answered with 502
  # (command recognized, not implemented) rather than 500 (unrecognized).
  @unimplemented_commands ~w(EXPN HELP TURN ETRN ATRN BDAT SEND SOML SAML)

  # Unrecognized commands still cost a round trip and, more importantly, reset
  # the session inactivity timer. Cap how many a single session may issue so a
  # client cannot hold a connection open indefinitely on junk traffic alone.
  @default_max_unknown_commands 10

  # Mirrors gen_smtp_server_session's ?TIMEOUT (3 minutes).
  @session_timeout 180_000

  @impl true
  def handle_other(cmd, _args, state) do
    count = Map.get(state, :unknown_commands, 0) + 1
    state = Map.put(state, :unknown_commands, count)

    if count >= max_unknown_commands(state) do
      Logger.info(
        "Closing session from #{inspect(state.meta[:ip])}: #{count} unrecognized commands"
      )

      # handle_other/3 has no way to stop the session, and the reply below is
      # only written to the socket after this call returns. Defer the shutdown
      # to handle_info/2 so the client still receives the 421.
      send(self(), :close_session)
      {~c"421 4.7.0 Too many unrecognized commands, closing connection", state}
    else
      {unknown_command_reply(cmd), state}
    end
  end

  defp unknown_command_reply(cmd) when is_binary(cmd) do
    if String.upcase(cmd) in @unimplemented_commands do
      ~c"502 5.5.1 Command not implemented"
    else
      ~c"500 5.5.2 Command unrecognized"
    end
  end

  defp unknown_command_reply(_cmd), do: ~c"500 5.5.2 Command unrecognized"

  defp max_unknown_commands(state) do
    case state.opts && state.opts[:max_unknown_commands] do
      n when is_integer(n) and n > 0 -> n
      _ -> @default_max_unknown_commands
    end
  end

  # gen_smtp offers an inactivity timeout only: each byte from the client
  # re-arms it. Valid but cheap commands, such as NOOP, thus keep a session
  # open for an unlimited time. An absolute deadline limits the full duration
  # of a session, independent of the traffic on it.
  @default_max_session_duration 1_800

  # Time between the deadline and the unconditional shutdown. The graceful path
  # below needs an idle moment, which a client that floods the session can
  # withhold.
  @session_deadline_grace 2_000

  defp schedule_session_deadline(opts) do
    case max_session_duration(opts) do
      :infinity -> :ok
      seconds -> Process.send_after(self(), :session_deadline, seconds * 1000)
    end
  end

  defp max_session_duration(opts) do
    case opts && opts[:max_session_duration] do
      :infinity -> :infinity
      n when is_integer(n) and n > 0 -> n
      _ -> @default_max_session_duration
    end
  end

  @impl true
  def handle_info(:close_session, state), do: {:stop, :normal, state}

  def handle_info(:session_deadline, state) do
    Logger.info("Closing session from #{inspect(state.meta[:ip])}: session deadline reached")

    # A zero timeout makes gen_smtp run its own timeout path, which writes
    # 421 to the socket and closes the connection. The client thus receives a
    # reply. gen_server cancels the zero timeout if a message from the client
    # arrives first, so arm an unconditional shutdown as a backstop.
    Process.send_after(self(), :close_session, @session_deadline_grace)
    {:noreply, state, 0}
  end

  # gen_smtp only re-arms its inactivity timeout with the value this callback
  # returns, so every other message must carry it forward.
  def handle_info(_info, state), do: {:noreply, state, @session_timeout}

  @impl true
  def terminate(reason, %{pipeline: pipeline, meta: meta}) do
    Enum.each(pipeline, fn {mod, adapter_state} ->
      if function_exported?(mod, :terminate, 3) do
        mod.terminate(reason, meta, adapter_state)
      end
    end)

    {:ok, reason, nil}
  end

  def terminate(reason, _state) do
    {:ok, reason, nil}
  end

  @impl true
  def code_change(_old, state, _extra), do: {:ok, state}

  # Build the AUTH mechanism list from the configured pipeline. PLAIN/LOGIN
  # are advertised when any adapter implements `auth/3`.
  defp merge_extensions(ours, builtin) do
    keywords = MapSet.new(ours, &extension_keyword/1)
    ours ++ Enum.reject(builtin, &MapSet.member?(keywords, extension_keyword(&1)))
  end

  defp extension_keyword({keyword, _value}), do: keyword |> to_string() |> String.upcase()

  defp auth_mechanisms(%{pipeline: pipeline}) do
    has_password? = Enum.any?(pipeline, fn {mod, _} -> function_exported?(mod, :auth, 3) end)
    if has_password?, do: "PLAIN LOGIN", else: ""
  end

  # After an AUTH command resolves, inform adapters of the outcome (`:ok` or
  # `:error`) so outcome-sensitive adapters can react — e.g. AuthRateLimit,
  # which counts only failed logins. This is the only point where the auth
  # result is known: `step(:auth, ...)` halts on the first rejecting adapter, so
  # an upstream adapter cannot otherwise observe a downstream auth failure.
  # Fire-and-forget like terminate/3: state changes are not threaded back, so
  # such adapters must persist via Feather.Storage.
  defp notify_auth_result(result, credentials, %{pipeline: pipeline, meta: meta}) do
    Enum.each(pipeline, fn {mod, adapter_state} ->
      if function_exported?(mod, :auth_result, 4) do
        mod.auth_result(result, credentials, meta, adapter_state)
      end
    end)
  end

  defp step(phase, arg, state) do
    case run_step(phase, arg, state) do
      {:halt, mod, reason, new_state} -> {:error, format_reason({mod, reason}), new_state}
      {:ok, new_state} -> {:ok, new_state}
    end
  end

  # Like step/3, but a halt keeps the halting adapter and its raw reason, so
  # the deliver phase can tell which recipients failed and how.
  defp run_step(phase, arg, %{pipeline: pipeline, meta: meta} = state) do
    Enum.reduce_while(pipeline, {[], meta}, fn {mod, adapter_state}, {acc, meta} ->
      if function_exported?(mod, phase, 3) do
        case apply(mod, phase, [arg, meta, adapter_state]) do
          {:ok, new_meta, new_state} ->
            {:cont, {[{mod, new_state} | acc], new_meta}}

          {:halt, reason, new_state} ->
            {:halt,
             {:halt, mod, reason,
              %{state | pipeline: acc ++ [{mod, new_state} | tl(pipeline)], meta: meta}}}
        end
      else
        {:cont, {[{mod, adapter_state} | acc], meta}}
      end
    end)
    |> case do
      {:halt, _mod, _reason, _new_state} = halt ->
        halt

      {new_pipeline, new_meta} ->
        {:ok, %{state | pipeline: Enum.reverse(new_pipeline), meta: new_meta}}
    end
  end

  # Validates the header section of an RFC 5322 message.
  #
  # Rejects messages with:
  # 1. NUL bytes or bare CR in headers (RFC 5322 §2.2 violation)
  # 2. Malformed header lines (invalid field name syntax)
  # 3. Bcc headers present in submission (MUA must strip before sending)
  # 4. Duplicate singleton headers (RFC 5322 §3.6)
  # 5. Continuation lines that look like injected headers
  #
  # Stripping of MTA-only / trust-bearing headers (Return-Path, Received,
  # Authentication-Results, DKIM-Signature, X-Spam-*) is NOT done here — it
  # is role-specific and lives in the configurable
  # `FeatherAdapters.Transformers.HeaderSanitizer` transformer so that, e.g.,
  # an internal MDA can preserve the Authentication-Results stamped by its
  # trusted upstream MTA instead of discarding it. Submission/forwarding
  # pipelines that accept untrusted mail MUST attach that transformer.
  defp sanitize_headers(data) do
    {_separator, parts} = split_headers_body(data)

    case parts do
      {headers_raw, _body} ->
        if String.contains?(headers_raw, "\0") do
          {:error, "550 5.6.0 Message rejected: NUL byte in header"}
        else
          lines = String.split(headers_raw, ~r/\r?\n/)

          with :ok <- validate_header_lines(lines),
               :ok <- validate_no_duplicate_singletons(lines) do
            {:ok, data}
          end
        end

      :no_body ->
        {:ok, data}
    end
  end

  defp split_headers_body(data) do
    cond do
      String.contains?(data, "\r\n\r\n") ->
        [h, b] = String.split(data, "\r\n\r\n", parts: 2)
        {"\r\n", {h, b}}

      String.contains?(data, "\n\n") ->
        [h, b] = String.split(data, "\n\n", parts: 2)
        {"\n", {h, b}}

      true ->
        {"\r\n", :no_body}
    end
  end

  defp validate_header_lines(lines) do
    result =
      Enum.find_value(lines, fn line ->
        cond do
          String.contains?(line, "\0") ->
            {:error, "550 5.6.0 Message rejected: NUL byte in header"}

          String.contains?(line, "\r") ->
            {:error, "550 5.6.0 Message rejected: bare CR in header"}

          String.match?(line, ~r/^Bcc:/i) ->
            {:error, "550 5.6.0 Message rejected: Bcc header must not be present in submission"}

          continuation_line_injection?(line) ->
            {:error, "550 5.6.0 Message rejected: header injection via continuation line"}

          not valid_header_line?(line) ->
            {:error, "550 5.6.0 Message rejected: malformed header"}

          true ->
            nil
        end
      end)

    result || :ok
  end

  # RFC 5322 §3.6: these headers MUST NOT appear more than once.
  @singleton_headers MapSet.new([
                       "from",
                       "sender",
                       "reply-to",
                       "to",
                       "cc",
                       "subject",
                       "date",
                       "message-id",
                       "in-reply-to",
                       "references",
                       "mime-version",
                       "content-type",
                       "content-transfer-encoding"
                     ])

  defp validate_no_duplicate_singletons(lines) do
    lines
    |> Enum.reject(fn line -> line == "" or String.match?(line, ~r/^[ \t]/) end)
    |> Enum.reduce_while(%{}, fn line, seen ->
      case String.split(line, ":", parts: 2) do
        [name, _value] ->
          key = String.downcase(name)

          if MapSet.member?(@singleton_headers, key) and Map.has_key?(seen, key) do
            {:halt, {:error, "550 5.6.0 Message rejected: duplicate #{name} header"}}
          else
            {:cont, Map.put(seen, key, true)}
          end

        _ ->
          {:cont, seen}
      end
    end)
    |> case do
      {:error, _} = err -> err
      %{} -> :ok
    end
  end

  # Detects continuation lines (starting with whitespace) that contain
  # what looks like an injected header field (e.g. "\tReply-To: attacker@evil.com").
  defp continuation_line_injection?(line) do
    case line do
      <<c, rest::binary>> when c in [?\s, ?\t] ->
        trimmed = String.trim_leading(rest)
        Regex.match?(~r/^[A-Za-z][A-Za-z0-9\-]*:\s/, trimmed)

      _ ->
        false
    end
  end

  defp valid_header_line?(""), do: true
  defp valid_header_line?(<<c, _rest::binary>>) when c in [?\s, ?\t], do: true

  defp valid_header_line?(line) do
    case String.split(line, ":", parts: 2) do
      [name, _value] ->
        byte_size(name) > 0 and valid_field_name?(name)

      _ ->
        false
    end
  end

  # RFC 5322 field names: printable US-ASCII except colon and space
  defp valid_field_name?(name) do
    name
    |> :binary.bin_to_list()
    |> Enum.all?(fn c -> c >= 33 and c <= 126 and c != ?: end)
  end

  defp format_reason({mod, reason}), do: FeatherAdapters.Adapter.reply(mod, reason)
end
