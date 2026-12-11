defmodule Feather.DMARC do
  @moduledoc """
  The parts of DMARC (RFC 7489) shared by `FeatherAdapters.AuthResults.DMARC`
  and `FeatherAdapters.SpamFilters.DMARC`: which domain a message claims to
  be from, and whether two domains align.
  """

  @doc """
  The domain of a message's `From:` field in lowercase ASCII, without a
  trailing dot.

    * `{:error, :no_from}`: there is no From field.
    * `{:error, :multiple_from}`: there are several, or one with addresses
      in different domains. A reader and a signature may each go by a
      different one, so no single domain can vouch for the message (RFC 7489
      §6.6.1).
    * `{:error, :bad_from}`: the field holds no well-formed address.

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

      iex> Feather.DMARC.organizational_domain("a.b.example.co.uk")
      "example.co.uk"
  """
  @spec organizational_domain(String.t()) :: String.t()
  def organizational_domain(domain) do
    domain = normalize(domain)

    case Domainatrex.parse(domain) do
      {:ok, %{domain: label, tld: suffix}} ->
        label <> "." <> suffix

      {:error, _} ->
        if String.starts_with?(domain, "[") or Domainatrex.tld?(domain),
          do: domain,
          else: domain |> String.split(".") |> Enum.take(-2) |> Enum.join(".")
    end
  end

  # In ASCII: domains in headers may be in Unicode (RFC 6532, RFC 8616 §5).
  defp normalize(domain),
    do: domain |> Feather.Address.to_ascii!() |> String.trim_trailing(".")

  # ---- the From field --------------------------------------------------------

  # The unfolded values of the From fields, line by line up to the first
  # empty one. `current` is the value of the From field being read, if any.
  defp from_fields(message, current, found) do
    {line, rest} =
      case :binary.split(message, "\n") do
        [line, rest] -> {line, rest}
        [line] -> {line, nil}
      end

    line = String.trim_trailing(line, "\r")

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
  # comments dropped and quoted strings blanked to "q": neither can then
  # be mistaken for an address or a separator.
  defp mailboxes("", :text, text, angles, done),
    do: {:ok, [{text, angles} | done]}

  defp mailboxes("", _state, _text, _angles, _done), do: {:error, :bad_from}

  defp mailboxes("\"" <> rest, state, text, angles, done) do
    case skip_quoted(rest) do
      {:ok, rest} -> mailboxes(rest, state, text <> "q", angles, done)
      :error -> {:error, :bad_from}
    end
  end

  defp mailboxes("(" <> rest, state, text, angles, done) do
    case skip_comment(rest, 1) do
      {:ok, rest} -> mailboxes(rest, state, text, angles, done)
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

  defp address_domain(address) do
    with [local, domain] <- :binary.split(address, "@", [:global]),
         true <- trim(local) != "",
         {:ok, domain} <- domain |> trim() |> Feather.Address.to_ascii(),
         true <-
           Regex.match?(~r/\A(?:\[[^\[\]\s]+\]|[^\s.\[\];:]+(?:\.[^\s.\[\];:]+)*)\z/, domain) do
      {:ok, domain}
    else
      _ -> :error
    end
  end

  defp trim(text), do: String.trim(text, " ") |> String.trim("\t") |> String.trim(" ")
end
