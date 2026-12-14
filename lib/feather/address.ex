defmodule Feather.Address do
  @moduledoc """
  Email addresses and domain names, including internationalized ones
  (SMTPUTF8, RFC 6531; IDNA 2008, RFC 5890–5894).

  A domain has two spellings: Unicode (`пример.рф`, *U-labels*) and
  ASCII (`xn--e1afmkfd.xn--p1ai`, *A-labels*). They name the same
  domain. DNS only knows the ASCII one.

  Feather converts every envelope address to its *canonical form* as
  it arrives (`Feather.Session`): the local part unchanged, the
  domain in lowercase ASCII. Adapters therefore only ever see ASCII
  domains, so they can split at `@`, compare domains and look them up
  in DNS without knowing about IDNA.

      iex> Feather.Address.normalize("Иван@Пример.РФ")
      {:ok, "Иван@xn--e1afmkfd.xn--p1ai"}

      iex> Feather.Address.normalize("user@Example.COM")
      {:ok, "user@example.com"}

  The local part is never changed: only the receiving domain may
  interpret it (RFC 5321 §2.4, RFC 6531 §3.2). It is not quite as the
  client sent it, though: gen_smtp removes the quotes of a quoted one
  (`"a b"@example.com`) before Feather sees the address.

  With the quotes gone, `a@b@example.com` could be a quoted local part
  or an address meant to pass for local here and be relayed elsewhere by
  the next server. So an envelope address with more than one `@`, or
  with characters that would change the command it is sent on in (`<`,
  `>`, control characters), is refused.

  ## Rules for domains

    * An ASCII domain is only lowercased. It is not checked against
      IDNA, which would refuse names in use today such as `ex_ample.com`.
    * A domain with non-ASCII characters is lowercased, NFC-normalized
      and converted with strict IDNA 2008 rules. Names IDNA 2008
      disallows, such as emoji or symbols (`😀.com`), are refused.
      IDNA 2008 keeps `ß` distinct (`faß.de` is not `fass.de`), unlike
      IDNA 2003.
    * An address literal (`[192.0.2.1]`, `[IPv6:...]`) is left as it is.
    * A trailing dot is dropped.
  """

  @doc """
  Splits an address at its last `@`. Only an address that did not go
  through `normalize/1` can have more than one. An address with no `@` (RFC 5321 allows
  `<Postmaster>`) has `nil` as its domain.

      iex> Feather.Address.split(~s("a@b"@example.com))
      {~s("a@b"), "example.com"}

      iex> Feather.Address.split("postmaster")
      {"postmaster", nil}
  """
  @spec split(String.t()) :: {String.t(), String.t() | nil}
  def split(address) when is_binary(address) do
    case :binary.matches(address, "@") do
      [] ->
        {address, nil}

      matches ->
        {at, 1} = List.last(matches)
        {binary_part(address, 0, at), binary_part(address, at + 1, byte_size(address) - at - 1)}
    end
  end

  @doc """
  The address in canonical form: local part unchanged, domain in
  lowercase ASCII (see the module doc). The null reverse-path `""` and
  addresses without a domain are returned unchanged.

  Errors:

    * `:invalid_domain`: the domain is not a valid internationalized
      name, or is missing after the `@`
    * `:invalid_address`: several `@`, or `<`, `>` or a control character
      (see the module doc)
    * `:invalid_utf8`: the address is not valid UTF-8

  ## Examples

      iex> Feather.Address.normalize("victim@elsewhere.example@local.example")
      {:error, :invalid_address}
  """
  @spec normalize(String.t()) ::
          {:ok, String.t()} | {:error, :invalid_address | :invalid_domain | :invalid_utf8}
  def normalize(address) when is_binary(address) do
    cond do
      not String.valid?(address) ->
        {:error, :invalid_utf8}

      # Control characters, C1 controls and Unicode line separators too:
      # they can't split an SMTP line, but they reach logs and Received:.
      Regex.match?(~r/[\x00-\x1F\x7F<>\x{80}-\x{9F}\x{2028}\x{2029}]|@.*@/su, address) ->
        {:error, :invalid_address}

      true ->
        case split(address) do
          {_local, nil} ->
            {:ok, address}

          {local, domain} ->
            with {:ok, ascii} <- to_ascii(domain), do: {:ok, local <> "@" <> ascii}
        end
    end
  end

  @doc """
  The domain in lowercase ASCII (A-labels), for DNS and for comparing.

      iex> Feather.Address.to_ascii("Пример.рф")
      {:ok, "xn--e1afmkfd.xn--p1ai"}

      iex> Feather.Address.to_ascii("Mail.Example.com.")
      {:ok, "mail.example.com"}

      iex> Feather.Address.to_ascii("😀.com")
      {:error, :invalid_domain}
  """
  @spec to_ascii(String.t()) :: {:ok, String.t()} | {:error, :invalid_domain}
  def to_ascii("[" <> _ = literal) do
    if Regex.match?(~r/\A\[[\x21-\x5A\x5E-\x7E]+\]\z/, literal),
      do: {:ok, literal},
      else: {:error, :invalid_domain}
  end

  def to_ascii(domain) when is_binary(domain) do
    # IDNA takes the three East Asian full stops for a dot too.
    domain = domain |> String.replace(["。", "．", "｡"], ".") |> String.trim_trailing(".")

    cond do
      domain == "" ->
        {:error, :invalid_domain}

      ascii?(domain) ->
        {:ok, String.downcase(domain)}

      not String.valid?(domain) ->
        {:error, :invalid_domain}

      # Label by label: ASCII labels are only lowercased, as in an ASCII
      # domain, so `a_b.рф` is accepted as `a_b.com` is.
      true ->
        domain
        |> String.downcase()
        |> :unicode.characters_to_nfc_binary()
        |> String.split(".")
        |> Enum.reduce_while({:ok, []}, fn label, {:ok, acc} ->
          case encode_label(label) do
            {:ok, ascii} -> {:cont, {:ok, [ascii | acc]}}
            error -> {:halt, error}
          end
        end)
        |> case do
          {:ok, labels} -> {:ok, labels |> Enum.reverse() |> Enum.join(".")}
          error -> error
        end
    end
  end

  defp encode_label(""), do: {:error, :invalid_domain}

  defp encode_label(label) do
    if ascii?(label), do: {:ok, label}, else: idna_encode(label)
  end

  @doc """
  Like `to_ascii/1`, but returns the domain unchanged (lowercased when
  ASCII) when it cannot be converted. For configuration and for
  domains read from message headers, where a bad name should simply
  not match anything rather than fail. A charlist or atom is fine too.
  """
  @spec to_ascii!(String.Chars.t()) :: String.t()
  def to_ascii!(domain) when not is_binary(domain), do: domain |> to_string() |> to_ascii!()

  def to_ascii!(domain) do
    case to_ascii(domain) do
      {:ok, ascii} -> ascii
      {:error, _} -> String.downcase(domain)
    end
  end

  @doc """
  An address in the form to compare addresses in: canonical, and all of
  it lowercase. For addresses in configuration, where one that is not
  valid should simply not match anything.

      iex> Feather.Address.comparable("Anna@Пример.рф")
      "anna@xn--e1afmkfd.xn--p1ai"
  """
  @spec comparable(String.t()) :: String.t()
  def comparable(address) do
    case normalize(address) do
      {:ok, canonical} -> String.downcase(canonical)
      {:error, _} -> String.downcase(address)
    end
  end

  @doc """
  An address from configuration in the form the envelope uses: the
  domain lowercase and in A-labels, the local part as written. An alias
  map key or target written `info@Example.com` or `anna@Пример.рф` then
  matches, or reaches, the recipient the session normalized. A value
  without a domain, or one that isn't valid, is returned as it is.

      iex> Feather.Address.configured("Anna@Пример.рф")
      "Anna@xn--e1afmkfd.xn--p1ai"
  """
  @spec configured(String.t()) :: String.t()
  def configured(address) when is_binary(address) do
    case normalize(address) do
      {:ok, canonical} -> canonical
      {:error, _} -> address
    end
  end

  @doc """
  An alias map (`%{address => target | [target]}`) with every address in
  it put through `configured/1`.
  """
  @spec configured_aliases(map()) :: map()
  def configured_aliases(aliases) when is_map(aliases) do
    Map.new(aliases, fn
      {key, targets} when is_list(targets) -> {configured(key), Enum.map(targets, &configured/1)}
      {key, target} -> {configured(key), configured(target)}
    end)
  end

  @doc """
  The domain in Unicode (U-labels), for showing to people. Returns it
  unchanged when it holds no valid `xn--` labels.

      iex> Feather.Address.to_unicode("xn--e1afmkfd.xn--p1ai")
      "пример.рф"
  """
  @spec to_unicode(String.t()) :: String.t()
  def to_unicode(domain) when is_binary(domain) do
    if String.contains?(String.downcase(domain), "xn--") do
      try do
        domain |> String.to_charlist() |> :idna.decode() |> List.to_string()
      catch
        _, _ -> domain
      end
    else
      domain
    end
  end

  @doc """
  Whether two domains are the same, whichever spelling each uses.

      iex> Feather.Address.same_domain?("пример.рф", "XN--E1AFMKFD.xn--p1ai")
      true
  """
  @spec same_domain?(String.t(), String.t()) :: boolean()
  def same_domain?(a, b), do: to_ascii!(a) == to_ascii!(b)

  @doc """
  Whether `text` (an address, or a whole message) has non-ASCII bytes,
  so that passing it on needs SMTPUTF8 (RFC 6531).

      iex> Feather.Address.needs_smtputf8?("user@xn--e1afmkfd.xn--p1ai")
      false

      iex> Feather.Address.needs_smtputf8?("иван@xn--e1afmkfd.xn--p1ai")
      true
  """
  @spec needs_smtputf8?(iodata()) :: boolean()
  def needs_smtputf8?(text), do: not ascii?(IO.iodata_to_binary(text))

  @doc """
  What to add to the `MAIL FROM` command for a message (RFC 6531 §3.4),
  given whether the next server offers SMTPUTF8, and which recipients
  can go in that transaction.

  Returns `{:ok, parameters, recipients, unsupported}`: `recipients` are
  sent with `parameters`, and `unsupported` can't go to this server at
  all. `:unsupported` when nothing can go.

    * The server offers SMTPUTF8: the parameter when the envelope needs
      it, and every recipient goes.
    * It doesn't: a non-ASCII sender means nothing can go. Otherwise the
      ASCII recipients go without the parameter, and only those with a
      non-ASCII address are `unsupported`, so one such recipient doesn't
      fail the rest.

  UTF-8 in the header section alone adds the parameter only with
  `smtputf8_headers: true` (default `false`). RFC 6531 asks for it, but
  a relay further on (Postfix, for one) may then refuse to pass such mail
  to a server without SMTPUTF8, where without the parameter it would be
  delivered as plain 8-bit mail. Latin-1 headers never add it: they are
  not UTF-8 mail.
  """
  @spec mail_parameters(String.t(), [String.t()], binary(), boolean(), keyword()) ::
          {:ok, String.t(), [String.t()], [String.t()]} | :unsupported
  def mail_parameters(from, rcpts, message, offered?, opts \\ []) do
    cond do
      offered? and needs_smtputf8?([from | rcpts]) ->
        {:ok, " SMTPUTF8", rcpts, []}

      offered? and Keyword.get(opts, :smtputf8_headers, false) and utf8_headers?(message) ->
        {:ok, " SMTPUTF8", rcpts, []}

      offered? ->
        {:ok, "", rcpts, []}

      needs_smtputf8?(from) ->
        :unsupported

      true ->
        case Enum.split_with(rcpts, &(not needs_smtputf8?(&1))) do
          {[], _} -> :unsupported
          {ascii, other} -> {:ok, "", ascii, other}
        end
    end
  end

  defp utf8_headers?(message) do
    [header_section | _] = :binary.split(message, ["\r\n\r\n", "\n\n"])
    needs_smtputf8?(header_section) and String.valid?(header_section)
  end

  # A byte-wise scan (no `u` flag), so it also works on non-UTF-8 input.
  defp ascii?(binary), do: not Regex.match?(~r/[\x80-\xFF]/, binary)

  defp idna_encode(domain) do
    {:ok,
     domain |> String.to_charlist() |> :idna.encode() |> List.to_string() |> String.downcase()}
  catch
    # idna signals invalid input with exit({bad_label, ...}) and friends.
    _kind, _reason -> {:error, :invalid_domain}
  end
end
