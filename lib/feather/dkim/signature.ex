defmodule Feather.DKIM.Signature do
  @moduledoc """
  A parsed and syntax-checked `DKIM-Signature:` field (RFC 6376 §3.5).

  `parse/1` enforces what a verifier must reject before doing any
  cryptography (RFC 6376 §6.1.1): `v=1`, the required tags present, a
  supported algorithm (RFC 8301, RFC 8463), `From` in `h=`, and an
  `i=` within `d=`.
  """

  alias Feather.DKIM.{Canonicalization, Crypto, Message, TagList}

  defstruct [
    :field,
    :algorithm,
    :signature,
    :body_hash,
    :canonicalization,
    :domain,
    :selector,
    :headers,
    :identity,
    :length,
    :timestamp,
    :expiration,
    :tags
  ]

  @typedoc """
    * `:field` — the exact field text, trailing CRLF included
    * `:signature` / `:body_hash` — decoded `b=` / `bh=`
    * `:canonicalization` — `{header, body}`
    * `:headers` — the `h=` names, lower-cased
    * `:identity` — `i=` (defaults to `@` + `d=`)
    * `:length` — `l=`, or `nil`
    * `:timestamp` / `:expiration` — `t=` / `x=` as Unix seconds, or `nil`
    * `:tags` — every tag as given, for logging and A-R properties
  """
  @type t :: %__MODULE__{
          field: binary(),
          algorithm: Crypto.algorithm(),
          signature: binary(),
          body_hash: binary(),
          canonicalization: {Canonicalization.algorithm(), Canonicalization.algorithm()},
          domain: String.t(),
          selector: String.t(),
          headers: [String.t()],
          identity: String.t(),
          length: non_neg_integer() | nil,
          timestamp: non_neg_integer() | nil,
          expiration: non_neg_integer() | nil,
          tags: TagList.t()
        }

  @required ~w(v a b bh d h s)

  # A field this long is not parsed: an RSA-4096 signature with a long h=
  # is well under it, and parsing costs time per byte.
  @max_field_bytes 8_192

  @doc false
  def max_field_bytes, do: @max_field_bytes

  @doc """
  Parses a `DKIM-Signature:` field text. Errors are atoms naming the
  problem (`:malformed_signature`, `:signature_too_long`, `:missing_tag`, `:bad_version`,
  `:unsupported_algorithm`, `:from_not_signed`, `:identity_mismatch`,
  ...); all of them are `permerror` results.
  """
  @spec parse(binary()) :: {:ok, t()} | {:error, atom()}
  def parse(field) when byte_size(field) > @max_field_bytes, do: {:error, :signature_too_long}

  def parse(field) do
    with {:ok, tags} <- tags(field),
         :ok <- require_tags(tags),
         :ok <- check_version(tags["v"]),
         {:ok, algorithm} <- Crypto.parse_algorithm(tags["a"]),
         {:ok, canon} <- Canonicalization.parse(tags["c"]),
         {:ok, signature} <- base64(tags["b"]),
         {:ok, body_hash} <- base64(tags["bh"]),
         {:ok, domain} <- domain(tags["d"]),
         {:ok, headers} <- header_list(tags["h"]),
         {:ok, identity} <- identity(tags["i"], domain),
         {:ok, length} <- optional_int(tags["l"], 76),
         {:ok, timestamp} <- optional_int(tags["t"], 12),
         {:ok, expiration} <- optional_int(tags["x"], 12),
         :ok <- check_times(timestamp, expiration),
         :ok <- check_query(tags["q"]) do
      {:ok,
       %__MODULE__{
         field: field,
         algorithm: algorithm,
         signature: signature,
         body_hash: body_hash,
         canonicalization: canon,
         domain: domain,
         selector: TagList.strip_fws(tags["s"]),
         headers: headers,
         identity: identity,
         length: length,
         timestamp: timestamp,
         expiration: expiration,
         tags: tags
       }}
    end
  end

  defp tags(field) do
    case TagList.parse(Message.value(field)) do
      {:ok, tags} -> {:ok, tags}
      {:error, _} -> {:error, :malformed_signature}
    end
  end

  defp require_tags(tags) do
    if Enum.all?(@required, &Map.has_key?(tags, &1)), do: :ok, else: {:error, :missing_tag}
  end

  defp check_version("1"), do: :ok
  defp check_version(_), do: {:error, :bad_version}

  defp base64(value) do
    case Base.decode64(TagList.strip_fws(value)) do
      {:ok, ""} -> {:error, :malformed_signature}
      {:ok, bin} -> {:ok, bin}
      :error -> {:error, :malformed_signature}
    end
  end

  defp domain(value) do
    d = value |> TagList.strip_fws() |> String.downcase() |> String.trim_trailing(".")
    if d == "", do: {:error, :bad_domain}, else: {:ok, d}
  end

  defp header_list(value) do
    names =
      value
      |> String.split(":")
      |> Enum.map(&(&1 |> TagList.strip_fws() |> String.downcase()))

    cond do
      Enum.any?(names, &(&1 == "")) -> {:error, :malformed_signature}
      "from" not in names -> {:error, :from_not_signed}
      true -> {:ok, names}
    end
  end

  # RFC 6376 §3.5 "i=": the domain part must be d= or a subdomain of it.
  defp identity(nil, domain), do: {:ok, "@" <> domain}

  defp identity(value, domain) do
    i = TagList.strip_fws(value)

    idomain = domain_part(i)

    if String.contains?(i, "@") and
         (idomain == domain or String.ends_with?(idomain, "." <> domain)),
       do: {:ok, i},
       else: {:error, :identity_mismatch}
  end

  # Digits only, and no more than RFC 6376 §3.5 allows: String.to_integer
  # raises on a number of a few million digits. Whitespace may surround
  # the number but not split it: "l=1 2" is not 12.
  defp optional_int(nil, _max_digits), do: {:ok, nil}

  defp optional_int(value, max_digits) do
    digits = TagList.trim_fws(value)

    if byte_size(digits) <= max_digits and Regex.match?(~r/\A[0-9]+\z/, digits),
      do: {:ok, String.to_integer(digits)},
      else: {:error, :malformed_signature}
  end

  defp check_times(t, x) when is_integer(t) and is_integer(x) and x < t,
    do: {:error, :malformed_signature}

  defp check_times(_, _), do: :ok

  defp check_query(nil), do: :ok

  defp check_query(q) do
    if q |> String.split(":") |> Enum.map(&TagList.strip_fws/1) |> Enum.member?("dns/txt"),
      do: :ok,
      else: {:error, :unsupported_query_method}
  end

  @doc """
  The identity's domain (the part of `i=` after `@`).
  """
  @spec identity_domain(t()) :: String.t()
  def identity_domain(%__MODULE__{identity: i}), do: domain_part(i)

  defp domain_part(identity) do
    identity
    |> String.split("@")
    |> List.last()
    |> String.downcase()
    |> String.trim_trailing(".")
  end

  @doc """
  The first eight characters of `b=`, for the RFC 6008 `header.b`
  property that tells signatures from the same domain apart.
  """
  @spec short_b(t()) :: String.t()
  def short_b(%__MODULE__{tags: tags}),
    do: tags["b"] |> TagList.strip_fws() |> String.slice(0, 8)
end
