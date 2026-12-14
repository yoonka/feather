defmodule Feather.ARC.Set do
  @moduledoc """
  One ARC Set (RFC 8617 §4.2): the `ARC-Authentication-Results`,
  `ARC-Message-Signature` and `ARC-Seal` fields sharing an instance.

    * `:instance` — the `i=` value, 1 for the first intermediary
    * `:cv` — the chain status that intermediary saw (`:none`, `:pass`,
      `:fail`)
    * `:seal_domain` / `:seal_selector` — `d=` / `s=` of the ARC-Seal:
      who vouches for this set
    * `:ams_domain` / `:ams_selector` — `d=` / `s=` of the
      ARC-Message-Signature
    * `:authentication_results` — the AAR payload: the authentication
      results that intermediary recorded, e.g.
      `"mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com"`
    * `:aar_field`, `:ams_field`, `:seal_field` — the exact field texts,
      which a sealer adding the next set signs over
    * `:ams`, `:seal` — the parsed signatures (internal)
  """

  defstruct [
    :instance,
    :cv,
    :seal_domain,
    :seal_selector,
    :ams_domain,
    :ams_selector,
    :authentication_results,
    :aar_field,
    :ams_field,
    :seal_field,
    :ams,
    :seal
  ]

  @type t :: %__MODULE__{
          instance: pos_integer(),
          cv: :none | :pass | :fail,
          seal_domain: String.t(),
          seal_selector: String.t(),
          ams_domain: String.t(),
          ams_selector: String.t(),
          authentication_results: String.t(),
          aar_field: binary(),
          ams_field: binary(),
          seal_field: binary(),
          ams: map() | nil,
          seal: map() | nil
        }

  @doc """
  The results recorded in the set's AAR, in order, as
  `{method, result, properties}`: method, result and property names
  lowercased, property values as written (`"header.from" => "Example.com"`). Comments are
  dropped; results that cannot be read are skipped.

      results(%Set{authentication_results: "mx.example.org; spf=pass smtp.mailfrom=example.com; dmarc=pass (p=none) header.from=example.com"})
      #=> [{"spf", "pass", %{"smtp.mailfrom" => "example.com"}},
      #    {"dmarc", "pass", %{"header.from" => "example.com"}}]
  """
  @spec results(t()) :: [{String.t(), String.t(), %{String.t() => String.t()}}]
  def results(%__MODULE__{authentication_results: payload}) when is_binary(payload) do
    case payload |> strip_comments() |> split_unquoted([";"]) do
      [_authserv_id | resinfos] -> Enum.flat_map(resinfos, &resinfo/1)
      _ -> []
    end
  end

  def results(_set), do: []

  # An AAR longer than this is not read strictly: a waiver needs a short,
  # plain AAR, and reading costs time per byte.
  @max_strict_bytes 4_096

  @doc """
  `results/1`, for an AAR that must be read exactly: `{:ok, results}`
  only when nothing in it is odd, otherwise `:error`. Odd means longer
  than #{@max_strict_bytes} bytes, an unbalanced quote or comment, a
  stray `=` (`dmarc = fail`), a result without a method or value, or a
  property given twice. `Feather.ARC.trusted_dmarc_pass/3` waives
  nothing on such an AAR, whoever wrote it.
  """
  @spec strict_results(t()) :: {:ok, [{String.t(), String.t(), map()}]} | :error
  def strict_results(%__MODULE__{authentication_results: payload} = set)
      when is_binary(payload) and byte_size(payload) <= @max_strict_bytes do
    with true <- balanced?(payload, 0, false),
         [_authserv_id | resinfos] <- payload |> strip_comments() |> split_unquoted([";"]),
         true <- Enum.all?(resinfos, &plain_resinfo?/1) do
      {:ok, results(set)}
    else
      _ -> :error
    end
  end

  def strict_results(_set), do: :error

  defp plain_resinfo?(text) do
    case split_unquoted(text, [" ", "\t", "\r", "\n"]) do
      [method_result | props] = tokens ->
        keys = Enum.map(props, &(&1 |> String.split("=", parts: 2) |> hd() |> String.downcase()))

        Enum.all?(tokens, &well_formed_token?/1) and
          match?([_, _], String.split(method_result, "=", parts: 2)) and
          length(Enum.uniq(keys)) == length(keys)

      [] ->
        false
    end
  end

  # name=value, both non-empty.
  defp well_formed_token?(token) do
    case String.split(token, "=", parts: 2) do
      [k, v] -> k != "" and v != ""
      _ -> false
    end
  end

  # Quotes closed and comments balanced, with backslash escapes.
  defp balanced?(<<>>, depth, quoted), do: depth == 0 and not quoted
  defp balanced?(<<"\\", _c, rest::binary>>, d, q), do: balanced?(rest, d, q)
  defp balanced?(<<"\\">>, _d, _q), do: false
  defp balanced?(<<?", rest::binary>>, 0, q), do: balanced?(rest, 0, not q)
  defp balanced?(<<?(, rest::binary>>, d, false), do: balanced?(rest, d + 1, false)
  defp balanced?(<<?), _rest::binary>>, 0, false), do: false
  defp balanced?(<<?), rest::binary>>, d, false), do: balanced?(rest, d - 1, false)
  defp balanced?(<<_c, rest::binary>>, d, q), do: balanced?(rest, d, q)

  defp resinfo(text) do
    case split_unquoted(text, [" ", "\t", "\r", "\n"]) do
      [method_result | props] ->
        case String.split(method_result, "=", parts: 2) do
          [method, result] when method != "" and result != "" ->
            # The method may carry a version: "dmarc/1".
            [method | _] = String.split(method, "/")
            [{String.downcase(method), String.downcase(result), properties(props)}]

          _ ->
            []
        end

      [] ->
        []
    end
  end

  defp properties(tokens) do
    for token <- tokens, [k, v] <- [String.split(token, "=", parts: 2)], into: %{} do
      {String.downcase(k), String.trim(v, ~s("))}
    end
  end

  # Splits at the separators that are not in a quoted string, which may
  # hold text of a client's choosing. Empty pieces are dropped.
  defp split_unquoted(text, separators), do: split_unquoted(text, separators, false, "", [])

  defp split_unquoted("", _separators, _quoted, piece, acc),
    do: [piece | acc] |> Enum.reverse() |> Enum.reject(&(&1 == ""))

  defp split_unquoted(<<"\\", c, rest::binary>>, seps, q, piece, acc),
    do: split_unquoted(rest, seps, q, <<piece::binary, "\\", c>>, acc)

  defp split_unquoted(<<?", rest::binary>>, seps, q, piece, acc),
    do: split_unquoted(rest, seps, not q, piece <> "\"", acc)

  defp split_unquoted(<<c, rest::binary>>, seps, q, piece, acc) do
    if not q and <<c>> in seps,
      do: split_unquoted(rest, seps, q, "", [piece | acc]),
      else: split_unquoted(rest, seps, q, <<piece::binary, c>>, acc)
  end

  # RFC 5322 comments, which may nest; quoted strings are left alone.
  defp strip_comments(text), do: strip_comments(text, 0, false, [])

  defp strip_comments(<<>>, _depth, _quoted, acc),
    do: acc |> Enum.reverse() |> IO.iodata_to_binary()

  defp strip_comments(<<"\\", c, rest::binary>>, d, q, acc),
    do: strip_comments(rest, d, q, if(d == 0, do: [<<"\\", c>> | acc], else: acc))

  defp strip_comments(<<?", rest::binary>>, 0, q, acc),
    do: strip_comments(rest, 0, not q, [?" | acc])

  defp strip_comments(<<?(, rest::binary>>, d, false, acc),
    do: strip_comments(rest, d + 1, false, acc)

  defp strip_comments(<<?), rest::binary>>, d, false, acc) when d > 0,
    do: strip_comments(rest, d - 1, false, acc)

  defp strip_comments(<<c, rest::binary>>, 0, q, acc), do: strip_comments(rest, 0, q, [c | acc])
  defp strip_comments(<<_c, rest::binary>>, d, q, acc), do: strip_comments(rest, d, q, acc)
end
