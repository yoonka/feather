defmodule Feather.DKIM do
  @moduledoc """
  DKIM signing and verification (RFC 6376), in Elixir, working on the
  message's raw octets.

  The message is never decoded and re-encoded: signing only adds a
  `DKIM-Signature:` field at the top, and verifying reads the message as
  received. That keeps other signatures on the message intact, which
  matters for forwarded mail and for ARC (RFC 8617).

  Algorithms: `rsa-sha256` and `ed25519-sha256` (RFC 8463).
  `rsa-sha1` signatures are reported as `permerror` (RFC 8301).

  ## Building blocks

  The pieces are separate modules so ARC can reuse them:

    * `Feather.DKIM.TagList` — `tag=value` lists
    * `Feather.DKIM.Message` — header fields and body, byte-exact
    * `Feather.DKIM.Canonicalization` — `simple` / `relaxed`, and the
      header data a signature covers
    * `Feather.DKIM.Crypto` — the signing algorithms
    * `Feather.DKIM.Key` — private keys, key records, DNS lookup

  ## Signing

      {:ok, pem} = File.read("/etc/feather/dkim/mail.pem")
      {:ok, key} = Feather.DKIM.Key.load_private(pem)

      {:ok, signed} =
        Feather.DKIM.sign(raw,
          domain: "example.com",
          selector: "mail",
          private_key: key
        )

  `Feather.DKIM.Key.record/1` gives the TXT record to publish at
  `mail._domainkey.example.com`.

  ## Verifying

      Feather.DKIM.verify(raw)
      #=> [%Feather.DKIM.Result{result: :pass, domain: "example.com", ...}]
  """

  alias Feather.DKIM.{Canonicalization, Crypto, Key, Message, Result, Signature, TagList}

  # RFC 6376 §5.4.1: header fields that should be signed when present.
  @default_headers ~w(
    from reply-to subject date to cc
    resent-date resent-from resent-sender resent-to resent-cc
    in-reply-to references
    list-id list-help list-unsubscribe list-unsubscribe-post list-subscribe
    list-post list-owner list-archive
    message-id mime-version content-type content-transfer-encoding
  )

  @default_max_signatures 10
  @default_timeout 5_000
  # With `:only_domains`, fields examined for each one checked.
  @examined_per_signature 5
  @line_width 76

  # ---- Signing --------------------------------------------------------------

  @doc """
  Signs `raw` and returns it with the `DKIM-Signature:` field prepended.
  The message is returned in SMTP wire form (CRLF line endings), which
  is the form the signature covers.

  Options:

    * `:domain` *(required)* — `d=`
    * `:selector` *(required)* — `s=`
    * `:private_key` *(required)* — from `Feather.DKIM.Key.load_private/2`
      or `Feather.DKIM.Key.ed25519_private/1`; it decides the algorithm
    * `:canonicalization` — `{header, body}`, each `:simple` or
      `:relaxed`. Default: `{:relaxed, :relaxed}`
    * `:headers` — header names to sign. Each name is signed as many
      times as it occurs. Default: the RFC 6376 §5.4.1 list
    * `:oversign` — names listed once more than they occur, so a field
      of that name cannot be added without breaking the signature.
      Default: `["from"]`
    * `:identity` — `i=`; must be within `:domain`
    * `:timestamp` — `t=` as Unix seconds; default now, `false` to omit
    * `:expires_in` — seconds after `t=` for `x=`; default none

  Errors: `:no_from` (the message has no `From:` field; RFC 6376 §5.4
  requires signing it), `:identity_mismatch`.
  """
  @spec sign(binary(), keyword()) :: {:ok, binary()} | {:error, atom()}
  def sign(raw, opts) do
    message = Message.parse(raw)

    with {:ok, field} <- signature_field(message, opts) do
      {:ok, field <> Message.to_crlf(raw)}
    end
  end

  @doc """
  Like `sign/2`, but returns only the `DKIM-Signature:` field text
  (CRLF-terminated). Accepts a raw message or a parsed
  `Feather.DKIM.Message`.
  """
  @spec signature_field(binary() | Message.t(), keyword()) :: {:ok, binary()} | {:error, atom()}
  def signature_field(raw, opts) when is_binary(raw),
    do: signature_field(Message.parse(raw), opts)

  def signature_field(%Message{} = message, opts) do
    domain = opts |> Keyword.fetch!(:domain) |> String.downcase()
    selector = Keyword.fetch!(opts, :selector)
    key = Keyword.fetch!(opts, :private_key)
    {hc, bc} = canon = Keyword.get(opts, :canonicalization, {:relaxed, :relaxed})
    algorithm = Crypto.algorithm_for(key)

    with :ok <- check_from(message),
         {:ok, identity} <- sign_identity(Keyword.get(opts, :identity), domain) do
      names = header_names(message, opts)
      body_hash = message.body |> then(&Canonicalization.body(bc, &1)) |> Crypto.hash()
      timestamp = sign_timestamp(Keyword.get(opts, :timestamp))
      expiration = timestamp && opts[:expires_in] && timestamp + opts[:expires_in]

      tags =
        [
          "v=1",
          "a=" <> Crypto.algorithm_name(algorithm),
          "c=" <> Canonicalization.format(canon),
          "d=" <> domain,
          "s=" <> selector,
          timestamp && "t=#{timestamp}",
          expiration && "x=#{expiration}",
          identity && "i=" <> identity
        ]
        |> Enum.reject(&(&1 in [nil, false]))
        |> Enum.map(&(&1 <> ";"))

      atoms = tags ++ h_atoms(names) ++ ["bh=" <> Base.encode64(body_hash) <> ";", "b="]

      {unsigned, col} = fold(atoms, "DKIM-Signature:")

      data = Canonicalization.header_data(hc, Message.select(message, names), unsigned)
      signature = Crypto.sign(algorithm, data, key) |> Base.encode64()

      {:ok, unsigned <> fold_base64(signature, col) <> "\r\n"}
    end
  end

  defp check_from(message) do
    if Message.count(message, "from") > 0, do: :ok, else: {:error, :no_from}
  end

  defp sign_identity(nil, _domain), do: {:ok, nil}

  defp sign_identity(identity, domain) do
    idomain = identity |> String.split("@") |> List.last() |> String.downcase()

    if idomain == domain or String.ends_with?(idomain, "." <> domain),
      do: {:ok, identity},
      else: {:error, :identity_mismatch}
  end

  defp sign_timestamp(false), do: nil
  defp sign_timestamp(nil), do: System.os_time(:second)
  defp sign_timestamp(t) when is_integer(t), do: t

  @doc false
  # The RFC 6376 §5.4.1 list `sign/2` uses by default.
  def default_headers, do: @default_headers

  @doc false
  # Names for h=: each wanted name once per occurrence, then `:oversign`.
  def header_names(message, opts) do
    wanted = opts |> Keyword.get(:headers, @default_headers) |> Enum.map(&String.downcase/1)
    oversign = opts |> Keyword.get(:oversign, ["from"]) |> Enum.map(&String.downcase/1)

    present =
      Enum.flat_map(Enum.uniq(wanted), fn name ->
        List.duplicate(name, Message.count(message, name))
      end)

    # RFC 6376 §5.4: From must be signed, whatever the options say.
    names = present ++ Enum.uniq(oversign)
    if "from" in names, do: names, else: ["from" | names]
  end

  # "h=from", ":to", ..., ":date;", joined without spaces, folding before
  # a colon. A folded line then starts with ":", never with a name, a colon
  # and a space, which looks like a header field slipped into a
  # continuation line and which Feather.Session refuses.
  defp h_atoms(names) do
    last = length(names) - 1

    names
    |> Enum.with_index()
    |> Enum.map(fn {name, i} ->
      atom = if i == 0, do: "h=" <> name, else: ":" <> name
      atom = if i == last, do: atom <> ";", else: atom
      if i == 0, do: atom, else: {:tight, atom}
    end)
  end

  # Joins atoms with single spaces, folding (CRLF + TAB) before an atom
  # that would pass the line width. Returns the text and its last column.
  # A `{:tight, atom}` is joined without the space.
  defp fold(atoms, start) do
    Enum.reduce(atoms, {start, String.length(start)}, fn atom, {text, col} ->
      {atom, sep} =
        case atom do
          {:tight, atom} -> {atom, ""}
          atom -> {atom, " "}
        end

      len = byte_size(atom)

      if col + byte_size(sep) + len > @line_width,
        do: {text <> "\r\n\t" <> atom, 8 + len},
        else: {text <> sep <> atom, col + byte_size(sep) + len}
    end)
  end

  # b= value: fill the current line, then whole lines. Folding
  # whitespace inside b= is ignored by verifiers, and it lies after the
  # point the signature was computed at, so it does not affect the data.
  defp fold_base64(b64, col) do
    first_len = max(@line_width - col, 0) |> min(byte_size(b64))
    <<first::binary-size(first_len), rest::binary>> = b64

    lines = for <<chunk::binary-size(64) <- rest>>, do: chunk
    tail_len = rem(byte_size(rest), 64)
    tail = binary_part(rest, byte_size(rest) - tail_len, tail_len)
    lines = if tail == "", do: lines, else: lines ++ [tail]

    Enum.reduce(lines, first, fn line, acc -> acc <> "\r\n\t" <> line end)
  end

  # ---- Verification ---------------------------------------------------------

  @doc """
  Verifies every `DKIM-Signature:` field on `raw`, top first, and
  returns one `Feather.DKIM.Result` per field. A message with no
  signature gives `[]` (an RFC 8601 `dkim=none`).

  Options:

    * `:resolver` — key lookup, see `Feather.DKIM.Key.fetch/3`
    * `:timeout` — how long the key lookups may take, all together, in
      ms. Only time spent looking up counts, not hashing or RSA. Once it
      is spent, keys are still taken from the cache, and signatures whose
      key is not there are `:temperror`. Signatures whose `d=` aligns with
      the From domain are looked up first, so a slow domain elsewhere in
      the message cannot use up their time. Default: #{@default_timeout}
    * `:now` — current Unix time, for `x=`. Default: now
    * `:max_signatures` — fields to check at most, so a message cannot
      make the verifier do unbounded DNS and RSA work. Default:
      #{@default_max_signatures}
    * `:only_domains` — a function from a `d=` domain to whether to check
      its signatures. The rest, and fields that do not parse, are left
      out, and count neither towards `:max_signatures` nor `:timeout`.
      Only the first `5 × :max_signatures` fields are examined.
  """
  @spec verify(binary() | Message.t(), keyword()) :: [Result.t()]
  def verify(raw_or_message, opts \\ [])

  def verify(raw, opts) when is_binary(raw), do: verify(Message.parse(raw), opts)

  def verify(%Message{} = message, opts) do
    max = Keyword.get(opts, :max_signatures, @default_max_signatures)
    budget = Keyword.get(opts, :timeout, @default_timeout)
    # Read once: the sort below would otherwise parse From per signature.
    from = from_domain(message)

    message
    |> Message.fields("dkim-signature")
    # `:only_domains` parses each field to read d=; this bounds the parsing.
    |> Enum.take(max * @examined_per_signature)
    |> only_domains(opts[:only_domains])
    |> Enum.take(max)
    |> Enum.with_index()
    |> Enum.sort_by(fn {field, _i} -> not aligned_with_from?(field, from) end)
    |> then(fn fields -> {fields, length(fields)} end)
    |> then(fn {fields, count} ->
      Enum.map_reduce(fields, {%{}, budget, count}, fn {field, i}, {memo, budget, left} ->
        {result, memo, budget} = verify_field(message, field, memo, {budget, left}, opts)
        {{i, result}, {memo, budget, left - 1}}
      end)
    end)
    |> elem(0)
    |> Enum.sort_by(fn {i, _result} -> i end)
    |> Enum.map(fn {_i, result} -> result end)
  end

  # Whether the signature's d= aligns (relaxed) with the From domain.
  defp aligned_with_from?(field, {:ok, from}) do
    case Signature.parse(field) do
      {:ok, sig} -> Feather.DMARC.aligned?(sig.domain, from, :relaxed)
      {:error, _} -> false
    end
  end

  defp aligned_with_from?(_field, _no_from), do: false

  defp from_domain(message) do
    case Message.fields(message, "from") do
      [] -> {:error, :no_from}
      fields -> Feather.DMARC.from_domain(IO.iodata_to_binary([fields, "\r\n"]))
    end
  end

  defp only_domains(fields, nil), do: fields

  defp only_domains(fields, wanted?) do
    Stream.filter(fields, fn field ->
      case Signature.parse(field) do
        {:ok, sig} -> wanted?.(sig.domain)
        {:error, _} -> false
      end
    end)
  end

  # `memo` holds what signatures share: the canonical body and its hashes,
  # and the canonical text of each signed header field.
  defp verify_field(message, field, memo, {budget, left}, opts) do
    case Signature.parse(field) do
      {:ok, sig} ->
        base = %Result{
          domain: sig.domain,
          selector: sig.selector,
          identity: sig.identity,
          algorithm: sig.algorithm,
          b: Signature.short_b(sig)
        }

        {body_hash, memo} = body_hash(message, sig, memo)
        {key, budget} = timed_fetch_key(sig, {budget, left}, opts)
        {result, memo} = check(message, sig, body_hash, memo, key, opts)
        {fill(base, result), memo, budget}

      {:error, reason} ->
        {unparsed_result(field, reason), memo, budget}
    end
  end

  defp check(message, sig, body_hash, memo, key, opts) do
    now = Keyword.get_lazy(opts, :now, fn -> System.os_time(:second) end)

    # The key comes first so every fail carries its t=y (testing) flag.
    with {:ok, key} <- key,
         :ok <- check_key(sig, key),
         :ok <- check_expiration(sig, now) |> with_key(key),
         :ok <- check_body_hash(sig, body_hash) |> with_key(key) do
      fields = Message.select(message, sig.headers, [sig.field])
      {data, memo} = header_data(elem(sig.canonicalization, 0), fields, sig.field, memo)

      cond do
        not Crypto.verify(sig.algorithm, data, sig.signature, key.key) ->
          {{:fail, :bad_signature, key}, memo}

        # l= left the end of the body out: anyone can have added it.
        unsigned_content?(sig, memo) ->
          {{:neutral, :unsigned_content, key}, memo}

        true ->
          {{:pass, nil, key}, memo}
      end
    else
      result -> {result, memo}
    end
  end

  # `Canonicalization.header_data/3`, with each field's canonical text kept
  # in `memo`: signatures over the same fields canonicalize them once.
  defp header_data(hc, fields, signature_field, memo) do
    {canonical, memo} =
      Enum.map_reduce(fields, memo, fn field, memo ->
        key = {:header, hc, field}

        case memo do
          %{^key => text} ->
            {text, memo}

          _ ->
            text = Canonicalization.header(hc, field)
            {text, Map.put(memo, key, text)}
        end
      end)

    data = IO.iodata_to_binary([canonical, Canonicalization.signature_field(hc, signature_field)])
    {data, memo}
  end

  defp with_key(:ok, _key), do: :ok
  defp with_key({result, reason}, key), do: {result, reason, key}

  defp fill(base, {result, reason, %Key{} = key}),
    do: %{base | result: result, reason: reason, testing: "y" in key.flags}

  defp fill(base, {result, reason}), do: %{base | result: result, reason: reason}

  defp check_expiration(%Signature{expiration: nil}, _now), do: :ok
  defp check_expiration(%Signature{expiration: x}, now) when now <= x, do: :ok
  defp check_expiration(_sig, _now), do: {:fail, :signature_expired}

  defp unsigned_content?(%Signature{length: nil}, _memo), do: false

  defp unsigned_content?(%Signature{canonicalization: {_, bc}, length: l}, memo),
    do: byte_size(Map.fetch!(memo, {:canonical, bc})) > l

  defp check_body_hash(_sig, :body_too_short), do: {:fail, :body_too_short}
  defp check_body_hash(%Signature{body_hash: bh}, bh), do: :ok
  defp check_body_hash(_sig, _other), do: {:fail, :body_hash_mismatch}

  # Several signatures usually share a canonicalization: canonicalize the
  # body once for each, and hash it once for each {canonicalization, l=}.
  # `l=` only cuts the canonical body short, so differing values cost a
  # hash each, not a canonicalization.
  defp body_hash(message, %Signature{canonicalization: {_, bc}, length: l}, memo) do
    {canonical, memo} = canonical_body(message, bc, memo)
    key = {:hash, bc, l}

    case memo do
      %{^key => hash} ->
        {hash, memo}

      _ ->
        hash =
          cond do
            is_nil(l) -> Crypto.hash(canonical)
            l > byte_size(canonical) -> :body_too_short
            true -> Crypto.hash(binary_part(canonical, 0, l))
          end

        {hash, Map.put(memo, key, hash)}
    end
  end

  defp canonical_body(message, bc, memo) do
    case memo do
      %{{:canonical, ^bc} => canonical} ->
        {canonical, memo}

      _ ->
        canonical = Canonicalization.body(bc, message.body)
        {canonical, Map.put(memo, {:canonical, bc}, canonical)}
    end
  end

  # The lookup gets what is left of the budget, and only the time it takes
  # is taken from it.
  # A lookup may take half of the time left while other signatures wait
  # their turn, so one domain whose DNS doesn't answer can't use it all up;
  # the last one may take all of it.
  defp timed_fetch_key(sig, {budget, left}, opts) do
    started = System.monotonic_time(:millisecond)
    share = if left > 1, do: div(budget, 2), else: budget
    deadline = started + max(share, 0)
    result = fetch_key(sig, Keyword.put(opts, :deadline, deadline))
    {result, budget - (System.monotonic_time(:millisecond) - started)}
  end

  defp fetch_key(sig, opts) do
    case Key.fetch(sig.domain, sig.selector, opts) do
      {:ok, key} -> {:ok, key}
      {:error, :temperror} -> {:temperror, :key_unavailable}
      {:error, reason} -> {:permerror, reason}
    end
  end

  defp check_key(sig, key) do
    cond do
      not Key.usable?(key, sig.algorithm) ->
        {:permerror, :inapplicable_key, key}

      # t=s: the i= domain must be exactly d= (RFC 6376 §3.6.1).
      "s" in key.flags and Signature.identity_domain(sig) != sig.domain ->
        {:permerror, :identity_mismatch, key}

      true ->
        :ok
    end
  end

  # A signature that did not parse: report what can still be read.
  defp unparsed_result(field, reason) do
    tags =
      with true <- byte_size(field) <= Signature.max_field_bytes(),
           {:ok, tags} <- TagList.parse(Message.value(field)) do
        tags
      else
        _ -> %{}
      end

    %Result{
      result: :permerror,
      reason: reason,
      domain: tags["d"] && tags["d"] |> TagList.strip_fws() |> String.downcase(),
      selector: tags["s"] && TagList.strip_fws(tags["s"])
    }
  end
end
