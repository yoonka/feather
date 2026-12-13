defmodule Feather.DNS do
  @moduledoc """
  DNS lookups with caching, positive and negative (RFC 2308).

      Feather.DNS.lookup("example.com", :mx)
      #=> {:ok, [{10, "mx1.example.com"}]}

  ## Answers

    * `{:ok, records}`: the name exists. `records` is empty when it has
      no records of that type (NODATA).
    * `{:error, :nxdomain}`: the name does not exist. A name DNS cannot
      hold (an empty label, a label over 63 octets, a name over 253, or
      non-ASCII characters), or one with a backslash, gives this too,
      without a query: `:inet_res` would raise on it.
    * `{:error, reason}`: the lookup failed (`:timeout`, `:servfail`,
      `:refused`, ...). Temporary: try again later.

  Records come as:

    * `:mx`: `{preference, host}`, the host lowercased without its
      trailing dot. A null MX (RFC 7505) has `""` as its host.
    * `:txt`: the record's strings joined into one.
    * `:a`, `:aaaa`: an address tuple.
    * any other type: the data as `:inet_dns` gives it.

  ## Caching

  Answers are kept in `Feather.Storage`:

    * a positive answer for the lowest TTL among its records, at most
      `:max_ttl` seconds (default one day);
    * NXDOMAIN and NODATA for the lower of the SOA record's TTL and its
      MINIMUM field (RFC 2308 §5), at most `:max_negative_ttl` seconds
      (default 3 hours, as RFC 2308 §5 suggests). A negative answer
      without an SOA record is not cached (RFC 2308 §5);
    * failures (timeouts, SERVFAIL) are not cached, so they are retried.

  Names come from clients, so the cache is bounded: while
  `Feather.Storage` holds 50,000 entries or more, answers are not stored, nor is an
  answer of over 8 KB.

  Without a running `Feather.Storage` (adapter unit tests, for
  instance), nothing is cached.

  ## Options

    * `:timeout`: milliseconds the lookup may take, retries included
      (default 5000).
    * `:cache`: `false` to bypass the cache (default `true`).
    * `:max_ttl`, `:max_negative_ttl`: caps, in seconds.
    * `:resolver`: a function `(name, type, timeout)` that returns
      `{:ok, records, ttl}`, `{:nxdomain, ttl}` or `{:error, reason}`,
      where `ttl` is in seconds or `nil` when the answer must not be
      cached. For tests. The default queries DNS with `:inet_res`.
  """

  alias Feather.Storage

  @type answer :: {:ok, [term()]} | {:error, :nxdomain | term()}

  @max_ttl 86_400
  @max_negative_ttl 10_800
  @max_entries 50_000
  @max_answer_bytes 8_192

  @doc "Looks up the `type` records of `name`. See the module doc."
  @spec lookup(String.t(), atom(), keyword()) :: answer()
  def lookup(name, type, opts \\ []) do
    name = name |> String.downcase() |> String.trim_trailing(".")
    if valid_name?(name), do: do_lookup(name, type, opts), else: {:error, :nxdomain}
  end

  # RFC 1035 §2.3.4. A backslash is refused as well: `:inet_res` reads it as
  # an escape, so `a\.b` is one label to it, which the length check below
  # does not see, and a name ending in one only ever times out.
  defp valid_name?(name) do
    byte_size(name) in 1..253 and
      not Regex.match?(~r/[^\x21-\x7E]|\\/, name) and
      name |> String.split(".") |> Enum.all?(&(byte_size(&1) in 1..63))
  end

  defp do_lookup(name, type, opts) do
    key = "dns:#{type}:#{name}"
    cache? = Keyword.get(opts, :cache, true)

    case cache? && cached(key) do
      {:ok, answer} ->
        answer

      _ ->
        resolver = Keyword.get(opts, :resolver, &resolve/3)
        result = resolver.(name, type, Keyword.get(opts, :timeout, 5_000))
        {answer, ttl} = answer_and_ttl(result, opts)
        if cache? and is_integer(ttl) and ttl > 0, do: store(key, answer, ttl)
        answer
    end
  end

  @doc """
  The addresses of `host`: IPv4 first, then IPv6. NXDOMAIN when the
  name does not exist; `{:ok, []}` when it exists without addresses.
  A failed AAAA lookup does not hide the A records.
  """
  @spec addresses(String.t(), keyword()) :: {:ok, [:inet.ip_address()]} | {:error, term()}
  def addresses(host, opts \\ []) do
    case {lookup(host, :a, opts), lookup(host, :aaaa, opts)} do
      {{:error, :nxdomain}, {:error, :nxdomain}} -> {:error, :nxdomain}
      {{:ok, v4}, {:ok, v6}} -> {:ok, v4 ++ v6}
      {{:ok, [_ | _] = v4}, _} -> {:ok, v4}
      {_, {:ok, [_ | _] = v6}} -> {:ok, v6}
      {{:error, reason}, _} when reason != :nxdomain -> {:error, reason}
      {_, {:error, reason}} when reason != :nxdomain -> {:error, reason}
      # One family NXDOMAIN, the other NODATA: the name exists, without addresses.
      _ -> {:ok, []}
    end
  end

  defp answer_and_ttl({:ok, records, ttl}, opts),
    do: {{:ok, records}, cap(ttl, opts, records == [])}

  defp answer_and_ttl({:nxdomain, ttl}, opts), do: {{:error, :nxdomain}, cap(ttl, opts, true)}
  defp answer_and_ttl({:error, reason}, _opts), do: {{:error, reason}, nil}

  defp cap(nil, _opts, _negative?), do: nil

  defp cap(ttl, opts, true = _negative?),
    do: min(ttl, Keyword.get(opts, :max_negative_ttl, @max_negative_ttl))

  defp cap(ttl, opts, false), do: min(ttl, Keyword.get(opts, :max_ttl, @max_ttl))

  defp cached(key) do
    case Storage.get(key) do
      nil -> :miss
      answer -> {:ok, answer}
    end
  rescue
    ArgumentError -> :miss
  end

  defp store(key, answer, ttl) do
    if Storage.size() < @max_entries and :erlang.external_size(answer) <= @max_answer_bytes,
      do: Storage.put(key, answer, ttl: ttl)

    :ok
  rescue
    ArgumentError -> :ok
  end

  # ---- :inet_res ------------------------------------------------------------

  @doc false
  def resolve(name, type, timeout) do
    # `timeout` twice: as the option it spaces the retries, as the last
    # argument it limits the whole lookup. Alone, the option allows more than
    # twice as long for every name server.
    case :inet_res.resolve(
           String.to_charlist(name),
           :in,
           type,
           # Keep the reply on NXDOMAIN: its SOA record sets the negative TTL.
           [timeout: timeout, nxdomain_reply: true],
           timeout
         ) do
      {:ok, msg} ->
        answers = :inet_dns.msg(msg, :anlist)
        records = for rr <- answers, :inet_dns.rr(rr, :type) == type, do: data(type, rr)

        if records == [],
          do: {:ok, [], negative_ttl(msg)},
          else: {:ok, records, answers |> Enum.map(&:inet_dns.rr(&1, :ttl)) |> Enum.min()}

      {:error, {:nxdomain, msg}} ->
        {:nxdomain, negative_ttl(msg)}

      {:error, {reason, _msg}} ->
        {:error, reason}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp data(:mx, rr) do
    {pref, host} = :inet_dns.rr(rr, :data)
    {pref, host |> to_string() |> String.downcase() |> String.trim_trailing(".")}
  end

  defp data(:txt, rr), do: rr |> :inet_dns.rr(:data) |> Enum.map_join(&to_string/1)
  defp data(_type, rr), do: :inet_dns.rr(rr, :data)

  # RFC 2308 §5: the SOA record in the authority section bounds how long
  # a negative answer may be kept.
  defp negative_ttl(msg) do
    Enum.find_value(:inet_dns.msg(msg, :nslist), fn rr ->
      if :inet_dns.rr(rr, :type) == :soa do
        {_mname, _rname, _serial, _refresh, _retry, _expire, minimum} = :inet_dns.rr(rr, :data)
        min(:inet_dns.rr(rr, :ttl), minimum)
      end
    end)
  end
end
