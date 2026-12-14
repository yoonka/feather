defmodule FeatherAdapters.Delivery.MXDelivery do
  @moduledoc """
  A delivery adapter that performs direct remote delivery using MX records.

  `MXDelivery` sends email by performing a DNS MX lookup for each recipient's domain,
  and then delivering the message directly to that domain’s SMTP server via `:gen_smtp`.

  To optimize performance, recipients are grouped by domain and delivered once per domain.

  ## Use Cases

  - Self-hosted or outbound gateways that want to send mail without an upstream SMTP relay
  - Avoiding dependency on a third-party SMTP provider
  - Testing or controlled delivery to known domains

  ## Behavior

  - All recipients are grouped by domain, and each group is delivered in
    one transaction.
  - Each domain is resolved as RFC 5321 §5.1 requires:
    - its MX records are tried in order of preference, those of equal
      preference in random order, until one accepts the message;
    - only a domain with no MX records is delivered to its own address
      (the "implicit MX"); a domain that has MX records is never delivered
      to its address records, even when every MX fails;
    - a domain that does not exist, publishes a null MX (RFC 7505) or has
      neither MX nor address records fails permanently, while a DNS
      lookup that fails for a temporary reason fails temporarily.
  - Each host is resolved to its IPv4 (A) and then IPv6 (AAAA) addresses,
    which are tried in that order: an address that cannot be reached
    moves on to the host's next address, then to the next MX (RFC 5321
    §5.1). TLS still checks the host name, which is sent as SNI.
  - A permanent rejection (5xx) from an MX ends the group's attempt; a
    temporary one moves on to the next MX.
  - An address that could not be reached is skipped for a while (see
    `Feather.Utils.UnreachableHosts`).
  - DNS answers, including "no such domain" ones, are cached for as
    long as their TTL allows (see `Feather.DNS`).
  - If delivery fails for any domain group, the pipeline is halted with
    `{:failed_recipients, failures}`, listing only the recipients of the
    failed groups (see `FeatherAdapters.Adapter`).

  ## Options

    - `:hostname` / `:domain` (optional, default: `"localhost"`) — the name
      used in the SMTP HELO/EHLO handshake.
    - `:tls` (optional, default: `:always`) — `:always`, `:if_available` or
      `:never`, as for `:gen_smtp_client`.
    - `:tls_options` (optional) — passed to `:gen_smtp_client.send_blocking/2` under `:tls_options`.
      This can include:

        - `verify: :verify_peer`
        - `cacerts: :public_key.cacerts_get()`
        - Any other TLS options accepted by `:ssl.connect/4`
    - `:port` (optional, default: `25`) — the port to connect to.
    - `:unreachable_ttl` (optional, default: `300`) — seconds to skip a
      host after it could not be reached.
    - `:smtputf8_headers` (optional, default: `false`) — also send the
      `SMTPUTF8` parameter when only the headers hold UTF-8 (the envelope
      is ASCII) and the next server offers it. RFC 6531 asks for it, but
      a relay further on may then refuse to pass the message to a server
      without SMTPUTF8; without it, such mail goes as plain 8-bit mail.

  ## Example

      {FeatherAdapters.Delivery.MXDelivery,
       domain: "mail.myservice.com",
       tls_options: [verify: :verify_peer]}

  ## Example Flow

  Given these recipients:

      to: ["alice@gmail.com", "bob@outlook.com", "charlie@gmail.com"]

  The adapter will:

  1. Group them as:
      - gmail.com: ["alice@gmail.com", "charlie@gmail.com"]
      - outlook.com: ["bob@outlook.com"]

  2. Resolve the MX records of each domain.
  3. Deliver once per domain, trying its MX hosts in order.
  4. Halt with the recipients of every group that failed to deliver.

  ## Errors

  Each failed recipient carries the reply for its domain group, for
  example:

      "550 5.0.0 Remote server mx.example.org rejected: 550 5.1.1 no such user"
      "451 4.0.0 Remote server mx.example.org temporarily failed: 451 greylisted"
      "550 5.1.2 Domain exampel.org does not exist"
      "556 5.1.10 Domain example.com accepts no mail (null MX)"
      "451 4.4.3 DNS lookup for example.org failed: :timeout"
  """

  @behaviour FeatherAdapters.Adapter
  use FeatherAdapters.Transformers.Transformable
  alias Feather.Logger
  alias FeatherAdapters.Delivery.Remote

  @impl true
  def init_session(opts) do
    %{
      # EHLO takes an ASCII name (RFC 6531 §3.7.1).
      hostname:
        Feather.Address.to_ascii!(
          Keyword.get(opts, :hostname, Keyword.get(opts, :domain, "localhost"))
        ),
      tls: Keyword.get(opts, :tls, :always),
      tls_options: Keyword.get(opts, :tls_options, []),
      port: Keyword.get(opts, :port, 25),
      unreachable_ttl: Keyword.get(opts, :unreachable_ttl, 300),
      smtputf8_headers: Keyword.get(opts, :smtputf8_headers, false),
      # A test hook; see resolve/2.
      dns: Keyword.get(opts, :dns, &dns_lookup/2),
      local_domains: Keyword.get(opts, :local_domains, [])
    }
  end

  @impl true
  def deliver(raw, %{from: from, to: recipients} = meta, state) do
    results =
      recipients
      |> Enum.group_by(&domain_of/1)
      |> Enum.map(&deliver_grouped(&1, from, raw, state))

    # Each recipient fails on its own: report the failed ones, each with
    # its reply, so the delivered ones are not retried.
    failures =
      for {rcpt, reason} <- List.flatten(results),
          do: {rcpt, format_reason({:remote_delivery_failed, reason})}

    case failures do
      [] -> {:ok, meta, state}
      failures -> {:halt, {:failed_recipients, failures}, state}
    end
  end

  # The domain's failed recipients, each with its reason.
  defp deliver_grouped({domain, rcpts}, from, raw, state) do
    case resolve(domain, state.dns) do
      {:ok, hosts} ->
        try_hosts(hosts, domain, rcpts, from, raw, state)

      {:error, reason} ->
        Logger.warning("[REMOTE] Cannot route #{domain}: #{inspect(reason)}")
        Enum.map(rcpts, &{&1, reason})
    end
  end

  # RFC 5321 §5.1: try each host in order until the message is delivered.
  # A recipient rejected permanently is done with; one that failed for
  # anything else moves on to the next host. There is no fallback past the
  # last MX: a domain with MX records MUST NOT be delivered to its address
  # records.
  defp try_hosts(hosts, domain, rcpts, from, raw, state) do
    pending = Enum.map(rcpts, &{&1, :no_mx_hosts})

    {rejected, pending} =
      Enum.reduce_while(hosts, {[], pending}, fn host, {rejected, pending} ->
        pending_rcpts = Enum.map(pending, &elem(&1, 0))

        failures =
          case send_smtp(host, from, pending_rcpts, raw, state) do
            :ok -> []
            {:error, reason} -> Enum.map(pending_rcpts, &{&1, reason})
            {:failed_recipients, failures} -> failures
          end

        for {rcpt, reason} <- failures,
            do:
              Logger.warning(
                "[REMOTE] MX host #{host} failed #{rcpt} for #{domain}: #{inspect(reason)}"
              )

        {permanent, temporary} =
          failures
          |> Enum.map(&keep_temporary(&1, pending))
          |> Enum.split_with(fn {_, r} -> Remote.permanent?(r) and not utf8_unsupported?(r) end)

        if temporary == [],
          do: {:halt, {rejected ++ permanent, []}},
          else: {:cont, {rejected ++ permanent, temporary}}
      end)

    rejected ++ pending
  end

  # A host without SMTPUTF8 says nothing about the next one. But when an
  # earlier host only failed for now, it may yet take the message.
  defp keep_temporary({rcpt, reason}, pending) do
    case List.keyfind(pending, rcpt, 0) do
      {_, earlier} when earlier != :no_mx_hosts ->
        if utf8_unsupported?(reason), do: {rcpt, earlier}, else: {rcpt, reason}

      _ ->
        {rcpt, reason}
    end
  end

  defp utf8_unsupported?({:smtputf8_unsupported, _host}), do: true
  defp utf8_unsupported?(_reason), do: false

  # RFC 5321 §5.1: each address of the host in turn, IPv4 first, until
  # one can be reached. An SMTP reply, even a refusal, ends the host.
  defp send_smtp(host, from, rcpts, raw, state) do
    case host_addresses(host, state.dns) do
      {:ok, [_ | _] = addresses} ->
        try_addresses(addresses, host, {from, rcpts, raw}, state)

      {:ok, []} ->
        {:error, {:no_host_address, host, :nodata}}

      {:error, reason} ->
        {:error, {:no_host_address, host, reason}}
    end
  end

  # An address literal needs no lookup.
  defp host_addresses(host, dns) do
    case :inet.parse_strict_address(to_charlist(host)) do
      {:ok, address} -> {:ok, [address]}
      {:error, _} -> dns.(:address, host)
    end
  end

  defp try_addresses([address | rest], host, email, state) do
    case Remote.send(email, smtp_options(address, host, state),
           unreachable_ttl: state.unreachable_ttl,
           name: host,
           smtputf8_headers: Map.get(state, :smtputf8_headers, false)
         ) do
      {:error, reason} = error ->
        if rest != [] and unreachable?(reason),
          do: try_addresses(rest, host, email, state),
          else: error

      result ->
        result
    end
  end

  defp unreachable?({:host_unreachable, _}), do: true
  defp unreachable?(reason), do: Feather.Utils.UnreachableHosts.network_failure?(reason)

  defp smtp_options(address, host, state) do
    # gen_smtp binds the socket to the IPv4 wildcard unless told otherwise.
    family =
      if tuple_size(address) == 8, do: [:inet6, ip: {0, 0, 0, 0, 0, 0, 0, 0}], else: []

    [
      relay: :inet.ntoa(address),
      port: state.port,
      tls: state.tls,
      ssl: false,
      auth: :never,
      hostname: state.hostname,
      # The address is already resolved: no MX lookup of the MX host.
      no_mx_lookups: true,
      sockopts: family,
      # The connection is to an address; TLS still names the host.
      tls_options: Keyword.put_new(state.tls_options, :server_name_indication, to_charlist(host))
    ]
  end

  @doc """
  Resolves `domain` to the hosts to try, in order, as RFC 5321 §5.1
  requires.

  Returns `{:ok, hosts}`, or `{:error, reason}` where `reason` is one of
  `{:nxdomain, domain}`, `{:null_mx, domain}` and `{:no_address, domain}`
  (permanent), or `{:dns_error, domain, reason}` (temporary).

  `dns` performs the lookups: `dns.(:mx, domain)` returns
  `{:ok, [{preference, host}]}` or `{:error, reason}`, and
  `dns.(:address, name)` returns `{:ok, addresses}` (IPv4 first) or
  `{:error, reason}`. The default uses `Feather.DNS`, which caches.
  """
  @spec resolve(String.t(), (atom(), String.t() -> term())) ::
          {:ok, [String.t()]} | {:error, term()}
  def resolve(domain, dns \\ &dns_lookup/2) do
    case dns.(:mx, domain) do
      {:ok, []} ->
        # No MX records: the domain itself is the implicit MX.
        case dns.(:address, domain) do
          {:ok, [_ | _]} -> {:ok, [domain]}
          {:ok, []} -> {:error, {:no_address, domain}}
          {:error, :nxdomain} -> {:error, {:no_address, domain}}
          {:error, reason} -> {:error, {:dns_error, domain, reason}}
        end

      {:ok, records} ->
        # RFC 7505: a single "." MX says the domain accepts no mail.
        if Enum.any?(records, fn {_pref, host} -> host in [".", ""] end),
          do: {:error, {:null_mx, domain}},
          else: {:ok, order(records)}

      {:error, :nxdomain} ->
        {:error, {:nxdomain, domain}}

      {:error, reason} ->
        {:error, {:dns_error, domain, reason}}
    end
  end

  # Lower preference first; equal preferences in random order, to spread
  # the load across a domain's mail exchangers (RFC 5321 §5.1).
  defp order(records) do
    records
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(fn {_pref, hosts} -> Enum.shuffle(hosts) end)
  end

  @doc false
  def dns_lookup(:mx, domain), do: Feather.DNS.lookup(domain, :mx)

  def dns_lookup(:address, name), do: Feather.DNS.addresses(name)

  defp domain_of(rcpt) do
    rcpt
    |> String.downcase()
    |> String.split("@")
    |> List.last()
  end

  @impl true
  def format_reason({:failed_recipients, failures}),
    do: FeatherAdapters.Adapter.format_failures(failures)

  def format_reason({:remote_delivery_failed, {:nxdomain, domain}}),
    do: "550 5.1.2 Domain #{domain} does not exist"

  def format_reason({:remote_delivery_failed, {:null_mx, domain}}),
    do: "556 5.1.10 Domain #{domain} accepts no mail (null MX)"

  def format_reason({:remote_delivery_failed, {:no_address, domain}}),
    do: "550 5.4.4 Domain #{domain} has neither MX nor address records"

  def format_reason({:remote_delivery_failed, {:no_host_address, host, reason}}),
    do: "451 4.4.3 No address found for mail server #{host}: #{inspect(reason)}"

  def format_reason({:remote_delivery_failed, {:dns_error, domain, reason}}),
    do: "451 4.4.3 DNS lookup for #{domain} failed: #{inspect(reason)}"

  def format_reason({:remote_delivery_failed, reason}), do: Remote.format_error(reason)
end
