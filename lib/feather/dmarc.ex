defmodule Feather.DMARC do
  @moduledoc """
  The parts of DMARC (RFC 7489) shared by `FeatherAdapters.AuthResults.DMARC`
  and `FeatherAdapters.SpamFilters.DMARC`: which domain a message claims to
  be from, and whether two domains align.
  """

  @doc """
  The domain of a message's `From:` field, lowercased, without a trailing
  dot.

    * `{:error, :no_from}`: there is no From field.
    * `{:error, :multiple_from}`: there are several, or one with addresses
      in different domains. A reader and a signature may each go by a
      different one, so no single domain can vouch for the message (RFC 7489
      §6.6.1).
    * `{:error, :bad_from}`: the field holds no well-formed address, or is
      longer than 32 KB unfolded, which no mail client writes.

  Display names, quoted strings and comments are never taken for the address:

      iex> Feather.DMARC.from_domain("From: Bank@Support <ceo@bank.example>\\r\\n\\r\\n")
      {:ok, "bank.example"}

      iex> Feather.DMARC.from_domain("From: a@b.test\\r\\nFrom: c@d.test\\r\\n\\r\\n")
      {:error, :multiple_from}
  """
  @spec from_domain(binary()) ::
          {:ok, String.t()} | {:error, :no_from | :multiple_from | :bad_from}
  def from_domain(message) do
    case from_fields(message, nil, []) do
      [] -> {:error, :no_from}
      [value] -> domain_of_field(value)
      _ -> {:error, :multiple_from}
    end
  end

  @doc """
  Whether two domains align (RFC 7489 §3.1): in `:strict` mode when they
  are the same, in `:relaxed` mode when their organizational domains are.

      iex> Feather.DMARC.aligned?("mail.bank.example", "news.bank.example", :relaxed)
      true

      iex> Feather.DMARC.aligned?("a.co.uk", "b.co.uk", :relaxed)
      false
  """
  @spec aligned?(String.t(), String.t(), :strict | :relaxed) :: boolean()
  def aligned?(a, b, :strict), do: normalize(a) == normalize(b)

  def aligned?(a, b, :relaxed),
    do: organizational_domain(a) == organizational_domain(b)

  @doc """
  The organizational domain (RFC 7489 §3.2): the public suffix and one
  label more. A public suffix is its own; under a suffix the list does not
  know, it is the last two labels.

  The list holds internationalized suffixes in Unicode (`公司.cn`), so
  A-labels (`xn--55qx5d`) are decoded for the lookup. The result keeps the
  spelling it was given.

      iex> Feather.DMARC.organizational_domain("a.b.example.co.uk")
      "example.co.uk"

      iex> Feather.DMARC.organizational_domain("mail.bank.xn--55qx5d.cn")
      "bank.xn--55qx5d.cn"
  """
  @spec organizational_domain(String.t()) :: String.t()
  def organizational_domain(domain) do
    domain = normalize(domain)

    if String.starts_with?(domain, "[") do
      domain
    else
      labels = String.split(domain, ".")
      count = labels |> Enum.map(&decode_label/1) |> Enum.join(".") |> organizational_labels()
      labels |> Enum.take(-count) |> Enum.join(".")
    end
  end

  # How many labels, counted from the right, make up the organizational
  # domain.
  defp organizational_labels(domain) do
    case Domainatrex.parse(domain) do
      {:ok, %{tld: suffix}} -> label_count(suffix) + 1
      {:error, _} -> if Domainatrex.tld?(domain), do: label_count(domain), else: 2
    end
  end

  defp label_count(domain), do: length(String.split(domain, "."))

  # An A-label decoded to Unicode (RFC 3492); any other label, or one that
  # does not decode, as it is.
  defp decode_label("xn--" <> encoded = label) do
    case Feather.DMARC.Punycode.decode(encoded) do
      {:ok, decoded} -> decoded
      :error -> label
    end
  end

  defp decode_label(label), do: label

  defp normalize(domain), do: domain |> String.downcase() |> String.trim_trailing(".")

  # ---- the From field --------------------------------------------------------

  # The unfolded values of the From fields, line by line up to the first
  # empty one. `current` is the value of the From field being read, if any.
  defp from_fields(message, current, found) do
    {line, rest} =
      case :binary.split(message, "\n") do
        [line, rest] -> {line, rest}
        [line] -> {line, nil}
      end

    # One CR, as `Feather.DKIM.Message` takes it: a line of CR alone is not
    # the end of the header.
    line = String.replace_suffix(line, "\r", "")

    {current, found} =
      cond do
        current != nil and String.starts_with?(line, [" ", "\t"]) ->
          {[current, " ", line], found}

        value = from_value(line) ->
          {value, flush(current, found)}

        true ->
          {nil, flush(current, found)}
      end

    if line == "" or rest == nil,
      do: flush(current, found),
      else: from_fields(rest, current, found)
  end

  defp flush(nil, found), do: found
  defp flush(value, found), do: [IO.iodata_to_binary(value) | found]

  # Whitespace before the colon is obsolete syntax (RFC 5322 §4.5) that
  # DKIM verifiers and mail clients accept.
  defp from_value(line) do
    case Regex.run(~r/\Afrom[ \t]*:(.*)\z/is, line) do
      [_, value] -> value
      nil -> nil
    end
  end

  # A From field is a line or two. One of tens of kilobytes is not read: the
  # parse keeps a binary per comma-separated piece, so a field of many short
  # pieces would cost memory out of proportion to its size.
  @max_from_size 32_768

  defp domain_of_field(value) when byte_size(value) > @max_from_size, do: {:error, :bad_from}

  defp domain_of_field(value) do
    with {:ok, mailboxes} <- mailboxes(value, :text, "", [], []),
         {:ok, domains} <- domains(mailboxes) do
      case Enum.uniq(domains) do
        [domain] -> {:ok, domain}
        [] -> {:error, :bad_from}
        _ -> {:error, :multiple_from}
      end
    end
  end

  defp domains(mailboxes) do
    Enum.reduce_while(mailboxes, {:ok, []}, fn mailbox, {:ok, acc} ->
      case mailbox_domain(mailbox) do
        {:ok, domain} -> {:cont, {:ok, [domain | acc]}}
        :none -> {:cont, {:ok, acc}}
        :error -> {:halt, {:error, :bad_from}}
      end
    end)
  end

  # Splits a From value at its commas into {text, angle-addresses}, with
  # comments turned into a space and quoted strings into `"q"`: neither can
  # then be mistaken for an address or a separator, and neither leaves a
  # valid host name behind if it stood inside the domain.
  defp mailboxes("", :text, text, angles, done),
    do: {:ok, [{text, angles} | done]}

  defp mailboxes("", _state, _text, _angles, _done), do: {:error, :bad_from}

  defp mailboxes("\"" <> rest, state, text, angles, done) do
    case skip_quoted(rest) do
      {:ok, rest} -> mailboxes(rest, state, text <> ~s("q"), angles, done)
      :error -> {:error, :bad_from}
    end
  end

  defp mailboxes("(" <> rest, state, text, angles, done) do
    case skip_comment(rest, 1) do
      {:ok, rest} -> mailboxes(rest, state, text <> " ", angles, done)
      :error -> {:error, :bad_from}
    end
  end

  defp mailboxes("<" <> rest, :text, text, angles, done),
    do: mailboxes(rest, {:angle, text}, "", angles, done)

  defp mailboxes(">" <> rest, {:angle, text}, address, angles, done),
    do: mailboxes(rest, :text, text <> " ", [address | angles], done)

  defp mailboxes("," <> rest, :text, text, angles, done),
    do: mailboxes(rest, :text, "", [], [{text, angles} | done])

  defp mailboxes(<<char, _::binary>>, _state, _text, _angles, _done) when char in [?<, ?>],
    do: {:error, :bad_from}

  defp mailboxes(<<byte, rest::binary>>, state, text, angles, done),
    do: mailboxes(rest, state, <<text::binary, byte>>, angles, done)

  defp skip_quoted("\\" <> <<_, rest::binary>>), do: skip_quoted(rest)
  defp skip_quoted("\"" <> rest), do: {:ok, rest}
  defp skip_quoted(<<_, rest::binary>>), do: skip_quoted(rest)
  defp skip_quoted(""), do: :error

  defp skip_comment(rest, 0), do: {:ok, rest}
  defp skip_comment("\\" <> <<_, rest::binary>>, depth), do: skip_comment(rest, depth)
  defp skip_comment("(" <> rest, depth), do: skip_comment(rest, depth + 1)
  defp skip_comment(")" <> rest, depth), do: skip_comment(rest, depth - 1)
  defp skip_comment(<<_, rest::binary>>, depth), do: skip_comment(rest, depth)
  defp skip_comment("", _depth), do: :error

  # An address in angle brackets; what is around it is a display name.
  defp mailbox_domain({_text, [address]}), do: address_domain(address)
  defp mailbox_domain({_text, [_, _ | _]}), do: :error

  # A bare address. Text without @ is a piece of an unquoted display name
  # with a comma in it ("Doe, Jane <jane@example.com>").
  defp mailbox_domain({text, []}) do
    if :binary.match(text, "@") == :nomatch, do: :none, else: address_domain(text)
  end

  # The domain must be a host name (labels of letters, digits, marks, `-`
  # and `_`, in UTF-8 for an internationalized one) or an address literal.
  # Anything else, a comment or quoted string inside it among them, makes
  # the address malformed rather than naming some other domain.
  @host_name ~r/\A(?:\[[^\[\]\s]+\]|[\p{L}\p{N}\p{M}_-]+(?:\.[\p{L}\p{N}\p{M}_-]+)*)\z/u

  # Letters and marks that show as nothing: the Hangul fillers, the
  # combining grapheme joiner, and the variation selectors. After a domain
  # they would make `bank.example<U+3164>` a domain of its own, with no
  # DMARC record, that reads as `bank.example`. IDNA 2008 refuses them all.
  @invisible ~r/[\x{115F}\x{1160}\x{3164}\x{FFA0}\x{034F}\x{180B}-\x{180F}\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]/u

  defp address_domain(address) do
    with [local, domain] <- :binary.split(address, "@", [:global]),
         true <- trim(local) != "",
         domain = domain |> trim() |> normalize(),
         true <- String.valid?(domain) and Regex.match?(@host_name, domain),
         false <- Regex.match?(@invisible, domain) do
      {:ok, domain}
    else
      _ -> :error
    end
  end

  # Spaces and tabs, in any mix, at both ends.
  defp trim(text), do: text |> trim_leading() |> trim_trailing()

  defp trim_leading(<<char, rest::binary>>) when char in [?\s, ?\t], do: trim_leading(rest)
  defp trim_leading(text), do: text

  defp trim_trailing(text) do
    size =
      Enum.reduce_while((byte_size(text) - 1)..0//-1, byte_size(text), fn i, size ->
        if :binary.at(text, i) in [?\s, ?\t], do: {:cont, size - 1}, else: {:halt, size}
      end)

    binary_part(text, 0, size)
  end
end
