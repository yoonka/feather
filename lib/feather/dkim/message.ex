defmodule Feather.DKIM.Message do
  @moduledoc """
  Splits a raw RFC 5322 message into its header fields and body without
  changing any octets, as DKIM and ARC need (RFC 6376 §3.4, §5.4.2).

  The message is first put into SMTP wire form: every line ending
  becomes CRLF. Signatures are made over, and verified against, that
  form. Nothing else is rewritten.

  Each header field keeps its exact text, including continuation lines
  and the trailing CRLF. Fields are kept in message order (top first).
  """

  defstruct headers: [], body: ""

  @typedoc """
  A header field: its lower-cased name (or `nil` when the line is not a
  well-formed field) and its exact text, trailing CRLF included.
  """
  @type field :: {String.t() | nil, binary()}

  @type t :: %__MODULE__{headers: [field()], body: binary()}

  # RFC 5322 field name: printable US-ASCII except ":". Obsolete syntax
  # allows whitespace before the colon.
  @field_name ~r/\A([\x21-\x39\x3b-\x7e]+)[ \t]*:/

  @doc """
  Parses `raw` into header fields and body.
  """
  @spec parse(binary()) :: t()
  def parse(raw) when is_binary(raw) do
    wire = to_crlf(raw)

    {header_block, body} =
      cond do
        String.starts_with?(wire, "\r\n") ->
          {"", binary_part(wire, 2, byte_size(wire) - 2)}

        true ->
          case :binary.split(wire, "\r\n\r\n") do
            [head, body] -> {head <> "\r\n", body}
            [head] -> {head, ""}
          end
      end

    %__MODULE__{headers: split_fields(header_block), body: body}
  end

  @doc """
  Converts every line ending in `raw` to CRLF (bare LF becomes CRLF; an
  existing CRLF is left alone).
  """
  @spec to_crlf(binary()) :: binary()
  def to_crlf(raw) do
    # One pass, by the position of each LF: nothing is built per line, so
    # the cost goes by the size of the message, not by its number of lines.
    # A message with no bare LF, the usual case, is returned as it is.
    case bare_lf(raw, 0) do
      nil -> raw
      pos -> crlf_from(raw, pos, binary_part(raw, 0, pos))
    end
  end

  # The position of the first LF at or after `from` that no CR precedes.
  defp bare_lf(raw, from) do
    case :binary.match(raw, "\n", scope: {from, byte_size(raw) - from}) do
      :nomatch ->
        nil

      {pos, 1} ->
        if pos > 0 and :binary.at(raw, pos - 1) == ?\r, do: bare_lf(raw, pos + 1), else: pos
    end
  end

  # `acc` holds the converted message up to the bare LF at `pos`. Appending
  # to a binary in a loop reuses its buffer.
  defp crlf_from(raw, pos, acc) do
    acc = <<acc::binary, "\r\n">>
    from = pos + 1

    case bare_lf(raw, from) do
      nil -> <<acc::binary, binary_part(raw, from, byte_size(raw) - from)::binary>>
      next -> crlf_from(raw, next, <<acc::binary, binary_part(raw, from, next - from)::binary>>)
    end
  end

  defp split_fields(""), do: []

  defp split_fields(block) do
    block
    |> :binary.split("\r\n", [:global])
    |> drop_trailing_empty()
    |> Enum.reduce([], fn
      <<c, _::binary>> = line, [current | rest] when c in [?\s, ?\t] ->
        [current <> "\r\n" <> line | rest]

      line, acc ->
        [line | acc]
    end)
    |> Enum.reverse()
    |> Enum.map(fn text -> {field_name(text), text <> "\r\n"} end)
  end

  defp drop_trailing_empty(lines) do
    case List.last(lines) do
      "" -> List.delete_at(lines, -1)
      _ -> lines
    end
  end

  defp field_name(text) do
    case Regex.run(@field_name, text) do
      [_, name] -> String.downcase(name)
      nil -> nil
    end
  end

  @doc """
  Picks the header fields named in `names` (an `h=` list) following
  RFC 6376 §5.4.2: each occurrence of a name takes the bottom-most
  instance not already taken. A name with no instance left is skipped
  (it contributes the null string to the hash).

  `exclude` lists exact field texts that may not be selected, such as
  the signature field being verified.
  """
  @spec select(t() | [field()], [String.t()], [binary()]) :: [binary()]
  def select(message_or_fields, names, exclude \\ [])

  def select(%__MODULE__{headers: headers}, names, exclude),
    do: select(headers, names, exclude)

  def select(headers, names, exclude) when is_list(headers) do
    # name => instances, bottom-most first
    pools =
      headers
      |> Enum.reject(fn {name, text} -> is_nil(name) or text in exclude end)
      |> Enum.reverse()
      |> Enum.group_by(fn {name, _} -> name end, fn {_, text} -> text end)

    {selected, _} =
      Enum.reduce(names, {[], pools}, fn name, {acc, pools} ->
        name = String.downcase(name)

        case Map.get(pools, name, []) do
          [text | rest] -> {[text | acc], Map.put(pools, name, rest)}
          [] -> {acc, pools}
        end
      end)

    Enum.reverse(selected)
  end

  @doc """
  Number of header fields named `name` (case-insensitive).
  """
  @spec count(t(), String.t()) :: non_neg_integer()
  def count(%__MODULE__{headers: headers}, name) do
    name = String.downcase(name)
    Enum.count(headers, fn {n, _} -> n == name end)
  end

  @doc """
  The exact texts of all fields named `name`, top first.
  """
  @spec fields(t(), String.t()) :: [binary()]
  def fields(%__MODULE__{headers: headers}, name) do
    name = String.downcase(name)
    for {^name, text} <- headers, do: text
  end

  @doc """
  The value of a field text: everything after the first colon, with
  the trailing CRLF removed.
  """
  @spec value(binary()) :: binary()
  def value(field_text) do
    [_, value] = :binary.split(field_text, ":")
    strip_crlf(value)
  end

  @doc false
  def strip_crlf(text) do
    if String.ends_with?(text, "\r\n"),
      do: binary_part(text, 0, byte_size(text) - 2),
      else: text
  end
end
