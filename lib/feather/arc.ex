defmodule Feather.ARC do
  @moduledoc """
  Authenticated Received Chain (ARC, RFC 8617): validating and sealing.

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
  chain), `:pass` or `:fail`. `seal/2` runs the sealer algorithm of
  §5.1 and adds the next ARC Set.

  Every failure is permanent (§5.2.1): a DNS failure while fetching a
  key fails the chain, it is not a temporary error (though the result says
  that this is why, see `Feather.ARC.Result`). A failed chain must
  be treated like no chain at all (§5.2); a passing one tells the
  receiver which intermediaries vouch for which results, and whether to
  trust them is local policy.

  Canonicalization, key lookup and signature checks come from
  `Feather.DKIM`. To use ARC in a pipeline, see the
  [ARC how-to](set_up_arc.html).
  """

  alias Feather.ARC.{Result, Set}
  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message, Signature, TagList}

  @max_sets 50
  @default_timeout 5_000
  @line_width 76
  # Sets below the newest whose AMS oldest-pass checks, at most: a valid
  # chain of 50 would otherwise cost 100 key lookups at names it chose.
  @max_oldest_pass_sets 10
  # The largest ARC field read, as for DKIM-Signature. Parsing goes by the
  # number of folds, names and tags, so a larger one fails the chain unread.
  @max_field_bytes Signature.max_field_bytes()

  # RFC 8617 §4.1.2: never covered by an AMS.
  @unsignable ~w(authentication-results arc-authentication-results arc-message-signature arc-seal)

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

  # ---- Trusted sealers -------------------------------------------------------

  @doc """
  Checks a `:trusted_arc_sealers` option: a list of domain names.
  Raises `ArgumentError` on anything else, such as a bare string, which
  would otherwise never match and waive nothing without a word.
  """
  @spec trusted_sealers!(term()) :: [String.t()]
  def trusted_sealers!(sealers) when is_list(sealers) do
    if Enum.all?(sealers, &(is_binary(&1) and &1 != "")),
      do: sealers,
      else:
        raise(
          ArgumentError,
          ":trusted_arc_sealers must be a list of domain names, got: #{inspect(sealers)}"
        )
  end

  def trusted_sealers!(other),
    do:
      raise(
        ArgumentError,
        ":trusted_arc_sealers must be a list of domain names, got: #{inspect(other)}"
      )

  @doc """
  Finds a trusted intermediary's word that the message passed DMARC.

  Returns `{:ok, set}` for the newest `Feather.ARC.Set` that:

    * belongs to a chain that validated (`result: :pass`),
    * was sealed by a domain in `trusted_sealers`, or a subdomain of one,
    * still signs this message: its ARC-Message-Signature verifies, and
      covers the From field and the whole body. A seal only covers ARC
      fields, so a set can be copied onto any other message, and the
      chain continued from there;
    * records one DMARC result in its AAR: `dmarc=pass`, with
      `header.from` equal to `from_domain`. The AAR is read with
      `Feather.ARC.Set.strict_results/1`: anything odd in it (an
      unbalanced quote or comment, `dmarc = fail`, a property given
      twice, more than 4 KB) and the set doesn't count.

  A chain that failed for good returns `:error` before any AAR is read.

  So the trusted sealer is the one that handed the message over, or else
  nothing it signed was changed after it.

  Returns `:temperror` when there is none, but a DNS failure kept some
  set that records such a result from being checked: it may count on
  another try. Nothing vouches for that set yet.

  Otherwise `:error`. RFC 8617 leaves what to do with this to local
  policy (§7.2); the DMARC adapters use it to waive a failure
  (`:trusted_arc_sealers`).
  """
  @spec trusted_dmarc_pass(Result.t() | nil, [String.t()], String.t()) ::
          {:ok, Set.t()} | :temperror | :error
  def trusted_dmarc_pass(%Result{result: :fail, temperror: false}, _trusted, _from_domain),
    do: :error

  def trusted_dmarc_pass(%Result{} = chain, [_ | _] = trusted, from_domain) do
    from_domain = String.downcase(from_domain)
    trusted = Enum.map(trusted, &(&1 |> String.downcase() |> String.trim_trailing(".")))

    candidates =
      chain.sets
      |> Enum.reverse()
      |> Enum.filter(fn set ->
        signs_whole_message?(set) and trusted_sealer?(set.seal_domain, trusted) and
          dmarc_pass?(set, from_domain)
      end)

    # A nil oldest-pass: the sets examined, the newest and the ten below
    # it, validate; nothing is known of those further down.
    lowest = chain.oldest_pass || chain.instance - @max_oldest_pass_sets
    verified? = fn set -> chain.result == :pass and set.instance >= lowest end

    cond do
      set = Enum.find(candidates, verified?) -> {:ok, set}
      chain.temperror and candidates != [] -> :temperror
      true -> :error
    end
  end

  def trusted_dmarc_pass(_result, _trusted, _from_domain), do: :error

  defp trusted_sealer?(domain, trusted),
    do: Enum.any?(trusted, &(domain == &1 or String.ends_with?(domain, "." <> &1)))

  defp signs_whole_message?(%Set{ams: ams}), do: is_nil(ams.length) and "from" in ams.headers

  # Read strictly: anything odd in the AAR means no waiver.
  defp dmarc_pass?(set, from_domain) do
    results =
      case Set.strict_results(set) do
        {:ok, results} -> results
        :error -> []
      end

    case for {"dmarc", _, _} = result <- results, do: result do
      [{"dmarc", "pass", %{"header.from" => from}}] -> String.downcase(from) == from_domain
      _ -> false
    end
  end

  # ---- Sealing (RFC 8617 §5.1) ----------------------------------------------

  @doc """
  Adds the next ARC Set to `raw` and returns the message in SMTP wire
  form (CRLF line endings) with `ARC-Seal`, `ARC-Message-Signature` and
  `ARC-Authentication-Results` prepended.

  Seal last: after every change to the message, DKIM signing included
  (§5.1 step 1), or the new AMS will not verify.

  Options:

    * `:domain`, `:selector`, `:private_key` *(required)* — the sealer's
      `d=`, `s=` and key (from `Feather.DKIM.Key.load_private/2` or
      `Feather.DKIM.Key.ed25519_private/1`), used for both the AMS and
      the seal
    * `:authentication_results` *(required)* — the AAR's
      `authres-payload`: the authserv-id and the results this ADMD
      found, e.g. from `FeatherAdapters.AuthResults.payload/2`. RFC 8617
      §4.1.1 wants every result in one AAR
    * `:chain` — the `Feather.ARC.Result` of `verify/2` on this message,
      as validated on arrival. Used when it still matches the ARC fields
      on `raw`; otherwise, or when omitted, the chain is validated here
    * `:headers` — header names the AMS signs. Default: the
      `Feather.DKIM.sign/2` list plus `dkim-signature` (§4.1.2 asks for
      DKIM signatures to be covered). `Authentication-Results` and ARC
      fields are never signed
    * `:oversign` — as for `Feather.DKIM.sign/2`. Default: `["from"]`
    * `:canonicalization` — the AMS's `{header, body}`. Default
      `{:relaxed, :relaxed}`. The seal always uses relaxed
    * `:timestamp` — `t=` in Unix seconds; default now, `false` to omit
    * `:resolver`, `:timeout`, `:now` — for validating the chain

  The new set's `cv=` is the chain's status: `none` with no chain,
  `pass`, or `fail`. A failed chain's seal covers only the new set
  (§5.1.2), so later validators see it as failed too.

  Errors:

    * `:chain_failed` — the newest seal already says `cv=fail`; once
      broken, a chain is not continued (§5.1 step 2, §5.1.3)
    * `:too_many_sets` — the message already carries 50 sets
    * `:no_from` — the message has no `From:` field to sign
    * `:bad_authentication_results` — the payload holds a line break
      that would end the header field
  """
  @spec seal(binary(), keyword()) :: {:ok, binary()} | {:error, atom()}
  def seal(raw, opts) when is_binary(raw) do
    message = Message.parse(raw)
    payload = Keyword.fetch!(opts, :authentication_results)

    with :ok <- check_payload(payload),
         :ok <- check_from(message),
         :ok <- check_not_failed(message),
         instance = highest_instance(message) + 1,
         :ok <- check_count(instance),
         chain = chain_for(message, opts) do
      cv = cv_for(chain)
      key = Keyword.fetch!(opts, :private_key)
      algorithm = Crypto.algorithm_for(key)
      timestamp = seal_timestamp(Keyword.get(opts, :timestamp))
      domain = opts |> Keyword.fetch!(:domain) |> String.downcase()
      selector = Keyword.fetch!(opts, :selector)

      common = %{
        instance: instance,
        algorithm: algorithm,
        key: key,
        domain: domain,
        selector: selector,
        timestamp: timestamp
      }

      aar = "ARC-Authentication-Results: i=#{instance}; " <> payload <> "\r\n"
      ams = ams_field(message, common, opts)

      # §5.1.2: a failed chain's seal covers only the new set.
      earlier = if cv == "fail", do: [], else: chain.sets

      seal =
        signed_field("ARC-Seal:", seal_tags(common, cv), fn unsigned ->
          Crypto.sign(algorithm, seal_data(earlier, aar, ams, unsigned), key)
        end)

      {:ok, seal <> ams <> aar <> Message.to_crlf(raw)}
    end
  end

  defp check_payload(payload) do
    # Folding (CRLF followed by WSP) is fine; any other line break would
    # end the field and start a new one.
    if Regex.match?(~r/\r(?!\n)|(?<!\r)\n|\r\n(?![ \t])/, payload),
      do: {:error, :bad_authentication_results},
      else: :ok
  end

  defp check_from(message) do
    if Message.count(message, "from") > 0, do: :ok, else: {:error, :no_from}
  end

  # §5.1 step 2: the newest seal (highest instance) says cv=fail.
  defp check_not_failed(message) do
    newest =
      message
      |> Message.fields("arc-seal")
      |> Enum.flat_map(fn text ->
        case instance(:as, text) do
          {:ok, i} -> [{i, text}]
          :error -> []
        end
      end)
      |> Enum.max_by(&elem(&1, 0), fn -> nil end)

    with {_i, text} <- newest,
         {:ok, tags} <- TagList.parse(Message.value(text)),
         {:ok, :fail} <- cv(tags["cv"] || "") do
      {:error, :chain_failed}
    else
      _ -> :ok
    end
  end

  # The chain validated on arrival, if the ARC fields have not changed
  # since; otherwise validate it now.
  defp chain_for(message, opts) do
    case Keyword.get(opts, :chain) do
      %Result{} = chain -> if unchanged?(chain, message), do: chain, else: verify(message, opts)
      nil -> verify(message, opts)
    end
  end

  @doc false
  # Whether the ARC fields on `message` are those `chain` is the result of.
  def unchanged?(%Result{result: :none}, message), do: arc_fields(message) == []
  def unchanged?(%Result{result: :fail}, message), do: arc_fields(message) != []

  def unchanged?(%Result{result: :pass, sets: sets}, message) do
    expected = Enum.flat_map(sets, &[&1.aar_field, &1.ams_field, &1.seal_field])
    Enum.sort(expected) == Enum.sort(arc_fields(message))
  end

  defp arc_fields(message) do
    Enum.flat_map(
      ~w(arc-authentication-results arc-message-signature arc-seal),
      &Message.fields(message, &1)
    )
  end

  # §5.1 step 3: one more than the highest instance present, readable or
  # not among the rest.
  defp highest_instance(message) do
    [aar: "arc-authentication-results", ams: "arc-message-signature", as: "arc-seal"]
    |> Enum.flat_map(fn {kind, name} ->
      for text <- Message.fields(message, name), {:ok, i} <- [instance(kind, text)], do: i
    end)
    |> Enum.max(fn -> 0 end)
  end

  defp cv_for(%Result{result: :none}), do: "none"
  defp cv_for(%Result{result: :pass}), do: "pass"
  defp cv_for(%Result{result: :fail}), do: "fail"

  defp seal_timestamp(false), do: nil
  defp seal_timestamp(nil), do: System.os_time(:second)
  defp seal_timestamp(t) when is_integer(t), do: t

  defp ams_field(message, common, opts) do
    {hc, bc} = canon = Keyword.get(opts, :canonicalization, {:relaxed, :relaxed})

    wanted =
      opts
      |> Keyword.get(:headers, Feather.DKIM.default_headers() ++ ["dkim-signature"])
      |> Enum.map(&String.downcase/1)
      |> Enum.reject(&(&1 in @unsignable))

    oversign =
      opts
      |> Keyword.get(:oversign, ["from"])
      |> Enum.reject(&(String.downcase(&1) in @unsignable))

    names =
      Feather.DKIM.header_names(message, Keyword.merge(opts, headers: wanted, oversign: oversign))

    body_hash = Canonicalization.body(bc, message.body) |> Crypto.hash() |> Base.encode64()

    tags = [
      {"a", Crypto.algorithm_name(common.algorithm)},
      :b,
      {"bh", body_hash},
      {"c", Canonicalization.format(canon)},
      {"d", common.domain},
      {"h", header_list(names)},
      {"i", "#{common.instance}"},
      {"s", common.selector},
      common.timestamp && {"t", "#{common.timestamp}"}
    ]

    signed_field("ARC-Message-Signature:", tags, fn unsigned ->
      data = Canonicalization.header_data(hc, Message.select(message, names), unsigned)
      Crypto.sign(common.algorithm, data, common.key)
    end)
  end

  # Folded every 20 names: a message may have hundreds of To fields, and a
  # line at most 998 octets.
  defp header_list(names) do
    names |> Enum.chunk_every(20) |> Enum.map_join(":\r\n\t", &Enum.join(&1, ":"))
  end

  defp seal_tags(common, cv) do
    [
      {"a", Crypto.algorithm_name(common.algorithm)},
      :b,
      {"cv", cv},
      {"d", common.domain},
      {"i", "#{common.instance}"},
      {"s", common.selector},
      common.timestamp && {"t", "#{common.timestamp}"}
    ]
  end

  # Tags are written in alphabetical order, as the ARC test suite's
  # reference sealer does, so AMS signatures can be compared with it
  # byte for byte. `:b` marks where b= goes. It starts and ends a line of its own,
  # so the field with b= emptied is exactly the field as signed: the
  # signature is the same under simple and relaxed canonicalization.
  defp signed_field(name, tags, sign) do
    {before, [:b | rest]} =
      tags |> Enum.reject(&(&1 in [nil, false])) |> Enum.split_while(&(&1 != :b))

    head = fold(Enum.map(before, &tag_text(&1, ";")), name) <> "\r\n\tb="
    tail = ";\r\n\t" <> fold(tag_texts(rest), "")

    signature = sign.(head <> tail) |> Base.encode64()
    head <> wrap(signature, 64) <> tail <> "\r\n"
  end

  defp wrap(text, width) when byte_size(text) <= width, do: text

  defp wrap(text, width) do
    <<line::binary-size(width), rest::binary>> = text
    line <> "\r\n\t" <> wrap(rest, width)
  end

  defp tag_texts([]), do: []

  defp tag_texts(tags) do
    {init, [last]} = Enum.split(tags, -1)
    Enum.map(init, &tag_text(&1, ";")) ++ [tag_text(last, "")]
  end

  defp tag_text({k, v}, sep), do: k <> "=" <> v <> sep

  # Joins atoms with single spaces, folding (CRLF TAB) before one that
  # would pass the line width.
  defp fold(atoms, start) do
    atoms
    |> Enum.reduce({start, String.length(start)}, fn atom, {text, col} ->
      len = byte_size(atom)

      cond do
        text == "" -> {atom, len}
        col + 1 + len > @line_width -> {text <> "\r\n\t" <> atom, 8 + len}
        true -> {text <> " " <> atom, col + 1 + len}
      end
    end)
    |> elem(0)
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
            {oldest_pass, temperror?} = oldest_pass(message, sets, now, opts)

            %Result{
              result: :pass,
              instance: latest.instance,
              oldest_pass: oldest_pass,
              temperror: temperror?,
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
  # still validates, or 0 when all do; and whether a DNS failure ended it.
  # Only the #{@max_oldest_pass_sets} sets below the newest are examined;
  # when they all validate and there are more, the answer isn't known, and
  # is nil: an instance would say that the AMS below it failed.
  defp oldest_pass(message, sets, now, opts) do
    older = sets |> Enum.reverse() |> tl()
    examined = Enum.take(older, @max_oldest_pass_sets)

    default = if length(older) > @max_oldest_pass_sets, do: {nil, false}, else: {0, false}

    Enum.find_value(examined, default, fn set ->
      case verify_ams(message, set, now, opts) do
        :ok -> nil
        {:error, reason} -> {set.instance + 1, reason == :temperror}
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
      temperror: temperror?(reason),
      sets: sets
    }
  end

  defp temperror?({:ams_invalid, :temperror}), do: true
  defp temperror?({:seal_invalid, _instance, :temperror}), do: true
  defp temperror?(_reason), do: false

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
    data = seal_data(earlier, current.aar_field, current.ams_field, current.seal_field)

    with {:ok, key} <- fetch_key(seal.domain, seal.selector, seal.algorithm, opts) do
      if Crypto.verify(seal.algorithm, data, seal.signature, key.key),
        do: :ok,
        else: {:error, :bad_signature}
    end
  end

  # The data an ARC-Seal signs. Used by both the validator and the sealer.
  defp seal_data(earlier_sets, aar, ams, seal) do
    IO.iodata_to_binary([
      Enum.map(earlier_sets, fn s ->
        Enum.map([s.aar_field, s.ams_field, s.seal_field], &Canonicalization.header(:relaxed, &1))
      end),
      Canonicalization.header(:relaxed, aar),
      Canonicalization.header(:relaxed, ams),
      Canonicalization.signature_field(:relaxed, seal)
    ])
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
