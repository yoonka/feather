defmodule Feather.ARC do
  @moduledoc """
  Authenticated Received Chain (ARC, RFC 8617) validation.

  An intermediary that forwards or changes a message (a forwarder, a
  mailing list) can record the authentication results it saw in an
  *ARC Set* of three header fields:

    * `ARC-Authentication-Results` (AAR) — the results, like an
      `Authentication-Results` field with an instance tag `i=`
    * `ARC-Message-Signature` (AMS) — a DKIM-style signature over the
      message as that intermediary sent it on
    * `ARC-Seal` (AS) — a signature over all ARC Sets so far, binding
      them into a chain, with the chain status it saw (`cv=`)

  `verify/2` runs the validator algorithm of RFC 8617 §5.2 and returns a
  `Feather.ARC.Result` with the *Chain Validation Status*: `:none` (no
  chain), `:pass` or `:fail`.

  Every failure is permanent (§5.2.1): a DNS failure while fetching a
  key fails the chain, it is not a temporary error. A failed chain must
  be treated like no chain at all (§5.2); a passing one tells the
  receiver which intermediaries vouch for which results, and whether to
  trust them is local policy.

  Canonicalization, key lookup and signature checks come from
  `Feather.DKIM`.
  """

  alias Feather.ARC.{Result, Set}
  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message, Signature, TagList}

  @max_sets 50
  @default_timeout 5_000
  # Sets below the newest whose AMS oldest-pass checks, at most: a valid
  # chain of 50 would otherwise cost 100 key lookups at names it chose.
  @max_oldest_pass_sets 10
  # The largest ARC field read, as for DKIM-Signature. Parsing goes by the
  # number of folds, names and tags, so a larger one fails the chain unread.
  @max_field_bytes Signature.max_field_bytes()

  @doc """
  Validates the ARC chain on `raw` (a message or a parsed
  `Feather.DKIM.Message`).

  Options:

    * `:resolver` — key lookup, see `Feather.DKIM.Key.fetch/3`
    * `:timeout` — how long the key lookups may take, all together, in
      ms. Only time spent looking up counts, not hashing or RSA. Once it
      is spent, keys still come from the cache; a key that is not there
      counts as missing. Default: #{@default_timeout}
    * `:now` — Unix time, for `x=`
  """
  @spec verify(binary() | Message.t(), keyword()) :: Result.t()
  def verify(raw_or_message, opts \\ [])

  def verify(raw, opts) when is_binary(raw), do: verify(Message.parse(raw), opts)

  def verify(%Message{} = message, opts) do
    # A chain of 50 sets may need 61 keys, all from names of its choosing.
    # The budget is shared by every lookup of this call.
    budget = :atomics.new(1, signed: true)
    :atomics.put(budget, 1, Keyword.get(opts, :timeout, @default_timeout))
    opts = Keyword.put(opts, :budget, budget)

    fields = %{
      aar: Message.fields(message, "arc-authentication-results"),
      ams: Message.fields(message, "arc-message-signature"),
      as: Message.fields(message, "arc-seal")
    }

    cond do
      Enum.all?(Map.values(fields), &(&1 == [])) ->
        %Result{result: :none}

      # Before anything is parsed: what parsing costs goes by the number
      # and size of the fields.
      Enum.any?(Map.values(fields), &(length(&1) > @max_sets)) ->
        fail(:too_many_sets, [])

      Enum.any?(Map.values(fields), fn texts ->
        Enum.any?(texts, &(byte_size(&1) > @max_field_bytes))
      end) ->
        fail(:malformed_chain, [])

      true ->
        case collect(fields) do
          {:ok, by_instance} -> validate(message, by_instance, opts)
          {:error, reason} -> fail(reason, [])
        end
    end
  end

  # ---- Step 1: collect the ARC Sets -----------------------------------------

  # instance => %{aar: [texts], ams: [texts], as: [texts]}
  defp collect(fields) do
    tagged =
      for {kind, texts} <- fields, text <- texts do
        {kind, text, instance(kind, text)}
      end

    if Enum.any?(tagged, &match?({_, _, :error}, &1)) do
      {:error, :bad_instance}
    else
      {:ok,
       Enum.reduce(tagged, %{}, fn {kind, text, {:ok, i}}, acc ->
         Map.update(acc, i, %{kind => [text]}, fn set ->
           Map.update(set, kind, [text], &(&1 ++ [text]))
         end)
       end)}
    end
  end

  defp instance(:aar, text) do
    case Regex.run(~r/\A[ \t\r\n]*i[ \t\r\n]*=[ \t\r\n]*([0-9]+)[ \t\r\n]*;/, Message.value(text)) do
      [_, i] -> instance_value(i)
      nil -> :error
    end
  end

  defp instance(_signature, text) do
    with {:ok, tags} <- TagList.parse(Message.value(text)),
         i when is_binary(i) <- tags["i"] do
      instance_value(i)
    else
      _ -> :error
    end
  end

  # One or two digits (RFC 8617 §4.2.1).
  defp instance_value(i) do
    case digits(i, 2) do
      {:ok, n} when n >= 1 -> {:ok, n}
      _ -> :error
    end
  end

  # ---- Steps 2–7 ------------------------------------------------------------

  defp validate(message, by_instance, opts) do
    n = by_instance |> Map.keys() |> Enum.max()

    with :ok <- check_count(n),
         {:ok, sets} <- structure(by_instance, n),
         :ok <- check_latest_cv(sets),
         :ok <- check_cvs(sets) do
      verify_signatures(message, sets, opts)
    else
      {:error, reason, sets} -> fail(reason, sets)
      {:error, reason} -> fail(reason, [])
    end
  end

  defp check_count(n) when n > @max_sets, do: {:error, :too_many_sets}
  defp check_count(_n), do: :ok

  # §5.2 step 3 A/B: exactly one of each field for every instance 1..N.
  defp structure(by_instance, n) do
    complete? =
      Map.keys(by_instance) |> Enum.sort() == Enum.to_list(1..n) and
        Enum.all?(by_instance, fn {_i, set} ->
          match?(%{aar: [_], ams: [_], as: [_]}, set)
        end)

    if complete? do
      sets =
        for i <- 1..n do
          %{aar: [aar], ams: [ams], as: [as]} = by_instance[i]
          parse_set(i, aar, ams, as)
        end

      case Enum.find(sets, &match?({:error, _}, &1)) do
        nil -> {:ok, sets}
        {:error, reason} -> {:error, reason}
      end
    else
      # §5.2 step 2 still applies to a malformed chain whose newest seal
      # says fail, but the result is fail either way.
      {:error, :malformed_chain}
    end
  end

  defp parse_set(i, aar, ams_text, as_text) do
    with {:ok, ams} <- parse_ams(ams_text),
         {:ok, seal} <- parse_seal(as_text) do
      %Set{
        instance: i,
        cv: seal.cv,
        seal_domain: seal.domain,
        seal_selector: seal.selector,
        ams_domain: ams.domain,
        ams_selector: ams.selector,
        authentication_results: aar_payload(aar),
        aar_field: aar,
        ams_field: ams_text,
        seal_field: as_text,
        ams: ams,
        seal: seal
      }
    end
  end

  # Everything after "i=N;" in the AAR: the authres-payload.
  defp aar_payload(aar) do
    aar
    |> Message.value()
    |> then(&Regex.replace(~r/\A[ \t\r\n]*i[ \t\r\n]*=[ \t\r\n]*[0-9]+[ \t\r\n]*;/, &1, ""))
    |> String.replace(~r/\r\n[ \t]+/, " ")
    |> TagList.trim_fws()
  end

  # §5.2 step 2.
  defp check_latest_cv(sets) do
    if List.last(sets).cv == :fail, do: {:error, :chain_marked_failed, sets}, else: :ok
  end

  # §5.2 step 3 C.
  defp check_cvs(sets) do
    valid? =
      Enum.all?(sets, fn
        %Set{instance: 1, cv: cv} -> cv == :none
        %Set{cv: cv} -> cv == :pass
      end)

    if valid?, do: :ok, else: {:error, :bad_cv, sets}
  end

  defp verify_signatures(message, sets, opts) do
    latest = List.last(sets)
    now = Keyword.get_lazy(opts, :now, fn -> System.os_time(:second) end)
    # Only the AMSes that can be checked: the newest, and the ones below it
    # that oldest-pass examines.
    checked = sets |> Enum.reverse() |> Enum.take(@max_oldest_pass_sets + 1)
    opts = Keyword.put(opts, :body_hashes, body_hashes(message, checked))

    # §5.2 step 4.
    case verify_ams(message, latest, now, opts) do
      :ok ->
        # Step 6: every seal, newest first. Step 5, oldest-pass, comes after,
        # so that a broken chain does not cost a key lookup for every set.
        case Enum.find_value(Enum.reverse(sets), &seal_failure(&1, sets, opts)) do
          nil ->
            %Result{
              result: :pass,
              instance: latest.instance,
              oldest_pass: oldest_pass(message, sets, now, opts),
              sets: sets
            }

          reason ->
            fail(reason, sets)
        end

      {:error, reason} ->
        fail({:ams_invalid, reason}, sets)
    end
  end

  # §5.2 step 5: the lowest instance from which every AMS up to N-1
  # still validates, or 0 when all do. Only the #{@max_oldest_pass_sets}
  # sets below the newest are examined; when they all validate and there
  # are more, the answer isn't known, and is nil: an instance would say
  # that the AMS below it failed.
  defp oldest_pass(message, sets, now, opts) do
    older = sets |> Enum.reverse() |> tl()
    examined = Enum.take(older, @max_oldest_pass_sets)

    default = if length(older) > @max_oldest_pass_sets, do: nil, else: 0

    Enum.find_value(examined, default, fn set ->
      case verify_ams(message, set, now, opts) do
        :ok -> nil
        {:error, _} -> set.instance + 1
      end
    end)
  end

  # The body hash of every {body canonicalization, l=} the AMSes use: the
  # body is canonicalized once per canonicalization and hashed once per
  # pair, however many sets share them.
  defp body_hashes(message, sets) do
    pairs = sets |> Enum.map(&{elem(&1.ams.canonicalization, 1), &1.ams.length}) |> Enum.uniq()

    canonical =
      pairs
      |> Enum.map(&elem(&1, 0))
      |> Enum.uniq()
      |> Map.new(&{&1, Canonicalization.body(&1, message.body)})

    Map.new(pairs, fn {bc, l} = pair ->
      case truncate(Map.fetch!(canonical, bc), l) do
        {:ok, body} -> {pair, Crypto.hash(body)}
        {:error, reason} -> {pair, {:error, reason}}
      end
    end)
  end

  defp seal_failure(%Set{instance: k} = set, sets, opts) do
    case verify_seal(set, Enum.take(sets, k), opts) do
      :ok -> nil
      {:error, reason} -> {:seal_invalid, k, reason}
    end
  end

  defp fail(reason, sets) do
    %Result{
      result: :fail,
      reason: reason,
      instance: if(sets == [], do: nil, else: List.last(sets).instance),
      sets: sets
    }
  end

  # ---- ARC-Message-Signature ------------------------------------------------

  @ams_required ~w(i a b bh d h s)

  defp parse_ams(field) do
    with {:ok, tags} <- TagList.parse(Message.value(field)),
         true <- Enum.all?(@ams_required, &Map.has_key?(tags, &1)) || {:error, :missing_tag},
         {:ok, algorithm} <- Crypto.parse_algorithm(tags["a"]),
         {:ok, canon} <- Canonicalization.parse(tags["c"]),
         {:ok, signature} <- base64(tags["b"]),
         {:ok, body_hash} <- base64(tags["bh"]),
         {:ok, headers} <- ams_headers(tags["h"]),
         {:ok, length} <- optional_int(tags["l"], 76),
         {:ok, expiration} <- optional_int(tags["x"], 12) do
      {:ok,
       %{
         field: field,
         algorithm: algorithm,
         canonicalization: canon,
         signature: signature,
         body_hash: body_hash,
         headers: headers,
         length: length,
         expiration: expiration,
         domain: domain(tags["d"]),
         selector: TagList.strip_fws(tags["s"])
       }}
    else
      {:error, reason} -> {:error, {:malformed_ams, reason}}
    end
  end

  # §4.1.2 forbids a sealer from listing ARC header fields in h=. A
  # validator checks the signature as given, except that an AMS covering
  # an ARC-Seal fails: the seal is added after the AMS, so no valid AMS
  # can cover it (this is also what the ARC test suite expects). Blank
  # names (h= empty, or "from::to") select nothing.
  defp ams_headers(value) do
    names =
      value
      |> String.split(":")
      |> Enum.map(&(&1 |> TagList.strip_fws() |> String.downcase()))
      |> Enum.reject(&(&1 == ""))

    if "arc-seal" in names, do: {:error, :signs_arc_seal}, else: {:ok, names}
  end

  defp verify_ams(message, %Set{ams: ams}, now, opts) do
    {hc, bc} = ams.canonicalization

    with :ok <- expiration(ams.expiration, now),
         hash when is_binary(hash) <- Map.fetch!(opts[:body_hashes], {bc, ams.length}),
         true <- hash == ams.body_hash || {:error, :body_hash_mismatch},
         {:ok, key} <- fetch_key(ams.domain, ams.selector, ams.algorithm, opts) do
      fields = Message.select(message, ams.headers, [ams.field])
      data = Canonicalization.header_data(hc, fields, ams.field)

      if Crypto.verify(ams.algorithm, data, ams.signature, key.key),
        do: :ok,
        else: {:error, :bad_signature}
    end
  end

  defp expiration(nil, _now), do: :ok
  defp expiration(x, now) when now <= x, do: :ok
  defp expiration(_x, _now), do: {:error, :signature_expired}

  defp truncate(body, nil), do: {:ok, body}
  defp truncate(body, l) when l <= byte_size(body), do: {:ok, binary_part(body, 0, l)}
  defp truncate(_body, _l), do: {:error, :body_too_short}

  # ---- ARC-Seal -------------------------------------------------------------

  @seal_required ~w(i a b d s cv)

  defp parse_seal(field) do
    with {:ok, tags} <- TagList.parse(Message.value(field)),
         true <- Enum.all?(@seal_required, &Map.has_key?(tags, &1)) || {:error, :missing_tag},
         :ok <- no_h_tag(tags),
         {:ok, algorithm} <- Crypto.parse_algorithm(tags["a"]),
         {:ok, signature} <- base64(tags["b"]),
         {:ok, cv} <- cv(tags["cv"]) do
      {:ok,
       %{
         field: field,
         algorithm: algorithm,
         signature: signature,
         cv: cv,
         domain: domain(tags["d"]),
         selector: TagList.strip_fws(tags["s"])
       }}
    else
      {:error, reason} -> {:error, {:malformed_seal, reason}}
    end
  end

  # §4.1.3: an h= tag in a seal fails the chain.
  defp no_h_tag(%{"h" => _}), do: {:error, :h_tag_in_seal}
  defp no_h_tag(_tags), do: :ok

  defp cv(value) do
    case value |> TagList.strip_fws() |> String.downcase() do
      "none" -> {:ok, :none}
      "pass" -> {:ok, :pass}
      "fail" -> {:ok, :fail}
      _ -> {:error, :bad_cv}
    end
  end

  # §5.1.1: the seal of instance k covers sets 1..k — AAR, AMS, AS in
  # that order — with relaxed canonicalization, its own b= emptied.
  defp verify_seal(%Set{seal: seal}, chain, opts) do
    {earlier, [current]} = Enum.split(chain, -1)

    data =
      IO.iodata_to_binary([
        Enum.map(earlier, fn s ->
          [s.aar_field, s.ams_field, s.seal_field]
          |> Enum.map(&Canonicalization.header(:relaxed, &1))
        end),
        Canonicalization.header(:relaxed, current.aar_field),
        Canonicalization.header(:relaxed, current.ams_field),
        Canonicalization.signature_field(:relaxed, current.seal_field)
      ])

    with {:ok, key} <- fetch_key(seal.domain, seal.selector, seal.algorithm, opts) do
      if Crypto.verify(seal.algorithm, data, seal.signature, key.key),
        do: :ok,
        else: {:error, :bad_signature}
    end
  end

  # ---- Shared ---------------------------------------------------------------

  # §5.2.1: every error is permanent, DNS failures included. The lookup
  # gets what is left of the budget, and only its own time is taken off.
  defp fetch_key(domain, selector, algorithm, opts) do
    with {:ok, key} <- timed_fetch(domain, selector, opts) do
      if Key.usable?(key, algorithm), do: {:ok, key}, else: {:error, :inapplicable_key}
    end
  end

  defp timed_fetch(domain, selector, opts) do
    budget = opts[:budget]
    started = System.monotonic_time(:millisecond)
    deadline = started + max(:atomics.get(budget, 1), 0)
    result = Key.fetch(domain, selector, Keyword.put(opts, :deadline, deadline))
    :atomics.sub(budget, 1, System.monotonic_time(:millisecond) - started)
    result
  end

  defp base64(value) do
    case Base.decode64(TagList.strip_fws(value)) do
      {:ok, bin} when bin != "" -> {:ok, bin}
      _ -> {:error, :malformed_signature}
    end
  end

  defp optional_int(nil, _max_digits), do: {:ok, nil}

  defp optional_int(value, max_digits) do
    with :error <- digits(value, max_digits), do: {:error, :malformed_signature}
  end

  # String.to_integer raises on a number of a few million digits. White
  # space may stand around the number, not inside it: `l=1 2` is not 12.
  defp digits(value, max) do
    case Regex.run(~r/\A[ \t\r\n]*([0-9]+)[ \t\r\n]*\z/, value) do
      [_, number] when byte_size(number) <= max -> {:ok, String.to_integer(number)}
      _ -> :error
    end
  end

  defp domain(value),
    do: value |> TagList.strip_fws() |> String.downcase() |> String.trim_trailing(".")
end
