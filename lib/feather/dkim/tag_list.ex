defmodule Feather.DKIM.TagList do
  @moduledoc """
  Parser for the RFC 6376 §3.2 *tag=value* lists used by
  `DKIM-Signature:` fields, DKIM key records, and the ARC header fields
  (RFC 8617).

      iex> Feather.DKIM.TagList.parse("v=1; a=rsa-sha256; d=example.com")
      {:ok, %{"v" => "1", "a" => "rsa-sha256", "d" => "example.com"}}

  Folding whitespace around tags and values is removed; whitespace
  inside a value is kept (callers strip it from base64 values such as
  `b=` and `bh=`, where it is allowed anywhere). Tag names are
  case-sensitive. A tag given twice is an error (RFC 6376 §3.2: "Tags
  with duplicate names MUST NOT occur within a single tag-list"), as is
  a segment that is not of the form `name=value`. A trailing `;` is
  allowed.
  """

  @type t :: %{String.t() => String.t()}

  @tag_name ~r/\A[A-Za-z][A-Za-z0-9_]*\z/

  @doc """
  Parses a tag list. Returns `{:ok, map}` or `{:error, reason}` where
  `reason` is `:duplicate_tag`, `:empty_tag`, `:malformed_tag` or
  `:invalid_tag_name`.
  """
  @spec parse(String.t()) :: {:ok, t()} | {:error, atom()}
  def parse(value) when is_binary(value) do
    value
    |> :binary.split(";", [:global])
    |> drop_trailing_blank()
    |> Enum.reduce_while({:ok, %{}}, fn segment, {:ok, acc} ->
      case parse_segment(segment) do
        {:ok, name, val} ->
          if Map.has_key?(acc, name),
            do: {:halt, {:error, :duplicate_tag}},
            else: {:cont, {:ok, Map.put(acc, name, val)}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
  end

  # The grammar (RFC 6376 §3.2) allows one trailing ";", and nothing
  # empty between two semicolons.
  defp drop_trailing_blank(segments) do
    case Enum.split(segments, -1) do
      {rest, [last]} -> if blank?(last), do: rest, else: segments
      _ -> segments
    end
  end

  defp parse_segment(segment) do
    if blank?(segment) do
      {:error, :empty_tag}
    else
      case :binary.split(segment, "=") do
        [name, val] ->
          name = trim_fws(name)

          if Regex.match?(@tag_name, name),
            do: {:ok, name, trim_fws(val)},
            else: {:error, :invalid_tag_name}

        [_] ->
          {:error, :malformed_tag}
      end
    end
  end

  @doc false
  # Removes leading and trailing folding whitespace (SP, HTAB, CR, LF).
  # Byte-oriented so a value with non-UTF-8 octets does not raise.
  # Linear: a regex anchored at the end is retried from every position of
  # a whitespace run, and the runs come from the sender.
  def trim_fws(<<c, rest::binary>>) when c in ~c" \t\r\n", do: trim_fws(rest)
  def trim_fws(str), do: trim_trailing_fws(str, byte_size(str))

  defp trim_trailing_fws(str, size) do
    if size > 0 and :binary.at(str, size - 1) in ~c" \t\r\n",
      do: trim_trailing_fws(str, size - 1),
      else: binary_part(str, 0, size)
  end

  @doc false
  # Removes all folding whitespace, for base64 values.
  # One pass and no regex, as in Feather.DKIM.Canonicalization.
  def strip_fws(str),
    do: str |> :binary.split([" ", "\t", "\r", "\n"], [:global, :trim_all]) |> IO.iodata_to_binary()

  defp blank?(str), do: trim_fws(str) == ""
end
