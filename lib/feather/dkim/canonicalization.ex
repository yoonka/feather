defmodule Feather.DKIM.Canonicalization do
  @moduledoc """
  The RFC 6376 §3.4 canonicalization algorithms, and the construction of
  the data a header signature covers (§3.7). ARC (RFC 8617) uses the
  same algorithms, so the ARC code builds on this module.

  All functions work on bytes; header values with non-UTF-8 octets are
  handled.
  """

  alias Feather.DKIM.Message

  @type algorithm :: :simple | :relaxed

  # ---- Header fields --------------------------------------------------------

  @doc """
  Canonicalizes one header field text (as kept by `Feather.DKIM.Message`,
  trailing CRLF included).

    * `:simple` — unchanged.
    * `:relaxed` — name lower-cased; continuation lines unfolded; each run
      of whitespace reduced to one space; whitespace at the end of the
      value and around the colon removed; terminated by CRLF.
  """
  @spec header(algorithm(), binary()) :: binary()
  def header(:simple, field), do: field

  def header(:relaxed, field) do
    [name, value] = :binary.split(field, ":")

    name = name |> String.downcase() |> collapse() |> strip_leading_space()
    value = value |> :binary.replace("\r\n", "", [:global]) |> collapse() |> strip_leading_space()

    name <> ":" <> value <> "\r\n"
  end

  defp strip_leading_space(" " <> rest), do: rest
  defp strip_leading_space(text), do: text

  # ---- Body -----------------------------------------------------------------

  @doc """
  Canonicalizes a message body.

    * `:simple` — trailing empty lines removed; an empty body becomes a
      single CRLF.
    * `:relaxed` — whitespace at line ends removed, other runs of
      whitespace reduced to one space, trailing empty lines removed; an
      empty body stays empty.

  A non-empty result always ends in CRLF.
  """
  @spec body(algorithm(), binary()) :: binary()
  def body(:simple, body) do
    case strip_trailing_crlfs(body) do
      "" -> "\r\n"
      trimmed -> trimmed <> "\r\n"
    end
  end

  def body(:relaxed, body) do
    case strip_trailing_crlfs(collapse(body)) do
      "" -> ""
      trimmed -> trimmed <> "\r\n"
    end
  end

  # Each run of SP and HTAB reduced to one space, and removed before a CRLF
  # and at the end. One pass, building the result by appending: a global
  # regex replace costs time and memory per match, and the sender chooses
  # how many runs of whitespace there are.
  defp collapse(text),
    do: collapse(text, :binary.compile_pattern([" ", "\t", "\r\n"]), 0, <<>>, false)

  defp collapse(text, pattern, pos, acc, space?) do
    case :binary.match(text, pattern, scope: {pos, byte_size(text) - pos}) do
      :nomatch ->
        append(acc, binary_part(text, pos, byte_size(text) - pos), space?)

      {at, len} ->
        acc = append(acc, binary_part(text, pos, at - pos), space?)

        if len == 2,
          do: collapse(text, pattern, at + 2, <<acc::binary, "\r\n">>, false),
          else: collapse(text, pattern, at + 1, acc, true)
    end
  end

  defp append(acc, "", _space?), do: acc
  defp append(acc, segment, true), do: <<acc::binary, " ", segment::binary>>
  defp append(acc, segment, false), do: <<acc::binary, segment::binary>>

  defp strip_trailing_crlfs(body) do
    size = byte_size(body)

    if size >= 2 and binary_part(body, size - 2, 2) == "\r\n",
      do: strip_trailing_crlfs(binary_part(body, 0, size - 2)),
      else: body
  end

  # ---- Signature field ------------------------------------------------------

  @doc """
  Returns the signature field text with the value of its `b=` tag
  removed (RFC 6376 §3.5 "b=" and §3.7): everything else, whitespace
  included, is kept. The trailing CRLF is removed too, since the
  signature field is hashed without it.
  """
  @spec strip_b_value(binary()) :: binary()
  def strip_b_value(field) do
    [name, value] = :binary.split(Message.strip_crlf(field), ":")

    stripped =
      Regex.replace(~r/((?:\A|;)[ \t\r\n]*b[ \t\r\n]*=)[^;]*/, value, "\\1")

    name <> ":" <> stripped
  end

  @doc """
  The canonical form of a signature field as it enters the hash: `b=`
  emptied, canonicalized, and without its trailing CRLF.
  """
  @spec signature_field(algorithm(), binary()) :: binary()
  def signature_field(algorithm, field) do
    field
    |> strip_b_value()
    |> then(&header(algorithm, &1))
    |> Message.strip_crlf()
  end

  @doc """
  The data a header signature covers (RFC 6376 §3.7, step 2): the
  canonicalized `fields`, in order, followed by the canonicalized
  signature field with its `b=` value removed and no trailing CRLF.
  """
  @spec header_data(algorithm(), [binary()], binary()) :: binary()
  def header_data(algorithm, fields, signature_field) do
    IO.iodata_to_binary([
      Enum.map(fields, &header(algorithm, &1)),
      signature_field(algorithm, signature_field)
    ])
  end

  @doc """
  Parses a `c=` value into `{header_algorithm, body_algorithm}`. A
  missing part defaults to `:simple`.
  """
  @spec parse(String.t() | nil) ::
          {:ok, {algorithm(), algorithm()}} | {:error, :bad_canonicalization}
  def parse(nil), do: {:ok, {:simple, :simple}}

  def parse(value) do
    case String.split(String.downcase(value), "/") do
      [h] -> with {:ok, h} <- algo(h), do: {:ok, {h, :simple}}
      [h, b] -> with {:ok, h} <- algo(h), {:ok, b} <- algo(b), do: {:ok, {h, b}}
      _ -> {:error, :bad_canonicalization}
    end
  end

  defp algo("simple"), do: {:ok, :simple}
  defp algo("relaxed"), do: {:ok, :relaxed}
  defp algo(_), do: {:error, :bad_canonicalization}

  @doc """
  Renders `{header, body}` algorithms as a `c=` value.
  """
  @spec format({algorithm(), algorithm()}) :: String.t()
  def format({h, b}), do: "#{h}/#{b}"
end
