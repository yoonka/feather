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

    name = name |> String.downcase() |> trim_wsp()

    value =
      value
      |> :binary.replace("\r\n", "", [:global])
      |> then(&Regex.replace(~r/[ \t]+/, &1, " "))
      |> trim_wsp()

    name <> ":" <> value <> "\r\n"
  end

  defp trim_wsp(str), do: Regex.replace(~r/\A[ \t]+|[ \t]+\z/, str, "")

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
    collapsed =
      body
      |> then(&Regex.replace(~r/[ \t]+/, &1, " "))
      |> :binary.replace(" \r\n", "\r\n", [:global])
      |> strip_trailing_space()

    case strip_trailing_crlfs(collapsed) do
      "" -> ""
      trimmed -> trimmed <> "\r\n"
    end
  end

  defp strip_trailing_crlfs(body) do
    size = byte_size(body)

    if size >= 2 and binary_part(body, size - 2, 2) == "\r\n",
      do: strip_trailing_crlfs(binary_part(body, 0, size - 2)),
      else: body
  end

  defp strip_trailing_space(body) do
    size = byte_size(body)

    if size >= 1 and :binary.last(body) == ?\s,
      do: binary_part(body, 0, size - 1),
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
