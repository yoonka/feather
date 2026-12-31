defmodule FeatherAdapters.AuthResults do
  @moduledoc """
  Shared helpers for the RFC 7601 *Authentication-Results* adapter family.

  Each adapter in `FeatherAdapters.AuthResults.*` performs one
  authentication check (SPF, DKIM, DMARC, ARC) and records a structured
  entry on `meta[:auth_results]`. A downstream
  `FeatherAdapters.Transformers.AuthenticationResults` transformer
  consolidates those entries into a single header on the delivered
  message.

  An entry has the shape:

      %{
        method: :spf | :dkim | :dmarc | :arc,
        result: :pass | :fail | :softfail | :neutral | :none
              | :temperror | :permerror | :policy,
        properties: [ {"smtp.mailfrom", "user@example.org"}, ... ]
      }

  The entries on `meta[:auth_results]` are kept in insertion order so
  the rendered header reflects the SMTP-phase ordering of the checks
  (SPF at MAIL FROM, DKIM/DMARC at DATA).

  ## On-fail policy

  Every concrete adapter takes an `:on_fail` option:

    * `:pass_through` (default) — record the result and continue. The
      transformer will surface it; downstream filters / sieve rules can
      act on the header.
    * `:reject` — halt the SMTP session with a 550 when the verifier
      returns `:fail`. `:softfail`, `:neutral`, `:none` never reject.

  Temporary verifier failures are handled by `:on_temperror`:

    * `:pass_through` (default) — record `result: :temperror` and continue.
    * `:tempfail` — 451 (deferred).
    * `:reject` — 550.
  """

  alias Feather.Logger

  @type method :: :spf | :dkim | :dmarc | :arc
  @type result ::
          :pass | :fail | :softfail | :neutral | :none
          | :temperror | :permerror | :policy
  @type property :: {String.t(), String.t()}
  @type entry :: %{method: method(), result: result(), properties: [property()]}

  @doc """
  Append an entry to `meta[:auth_results]`.
  """
  @spec record(map(), method(), result(), [property()]) :: map()
  def record(meta, method, result, properties \\ []) do
    entry = %{method: method, result: result, properties: properties}
    Map.update(meta, :auth_results, [entry], &(&1 ++ [entry]))
  end

  @doc """
  Renders `entries` as an RFC 8601 `authres-payload`: the
  `authserv_id`, then one `method=result property=value ...` per entry,
  folded one per line. With no entries the payload is
  `"authserv_id; none"` (RFC 8601 §2.2).

  The `Authentication-Results:` header
  (`FeatherAdapters.Transformers.AuthenticationResults`) and the ARC
  `ARC-Authentication-Results:` header (`Feather.ARC.seal/2`) are both
  built from this, so they always say the same thing.

      payload("mx.example.com", [%{method: :spf, result: :pass, properties: [{"smtp.mailfrom", "a@b.org"}]}])
      #=> "mx.example.com;\r\n\tspf=pass smtp.mailfrom=a@b.org"
  """
  @spec payload(String.t(), [entry()]) :: String.t()
  def payload(authserv_id, []), do: "#{authserv_id}; none"

  def payload(authserv_id, entries) do
    "#{authserv_id};\r\n\t" <> Enum.map_join(entries, ";\r\n\t", &render_entry/1)
  end

  defp render_entry(%{method: method, result: result, properties: properties}) do
    Enum.map_join([{"#{method}", result} | properties], " ", fn {k, v} ->
      "#{k}=#{quote_if_needed(v)}"
    end)
  end

  # Longest value written; see limit/2.
  @max_value_bytes 255

  defp quote_if_needed(v) do
    # Values come from remote input (envelope sender, HELO, SPF exp=
    # text). A CR or LF reaching the header block would end the field and
    # let that input inject headers of its own, so collapse them.
    str =
      v
      |> to_string()
      |> String.replace(~r/[\r\n]+/, " ")
      |> String.trim()
      |> printable()
      |> limit(@max_value_bytes)

    # An RFC 8601 value is an RFC 2045 token (so no ":", "/" or "=") or
    # quoted; "@" may stand in an address.
    if Regex.match?(~r/\A[A-Za-z0-9._@+-]+\z/, str) do
      str
    else
      "\"" <> String.replace(str, ~r/(["\\])/, "\\\\\\1") <> "\""
    end
  end

  # Values come from the sender (d=, s=, the envelope): control characters
  # become "?", and so do 8-bit bytes that aren't UTF-8.
  defp printable(str) do
    utf8? = String.valid?(str)

    for <<byte <- str>>, into: <<>> do
      cond do
        byte < 0x20 or byte == 0x7F -> "?"
        byte >= 0x80 and not utf8? -> "?"
        true -> <<byte>>
      end
    end
  end

  # At most `max` bytes, cut between characters: a 2,000-character d= would
  # otherwise make a line longer than the 998 octets SMTP allows.
  defp limit(str, max) when byte_size(str) <= max, do: str

  defp limit(str, max) do
    str
    |> String.codepoints()
    |> Enum.reduce_while({0, []}, fn cp, {size, acc} ->
      if size + byte_size(cp) > max - 3,
        do: {:halt, {size, acc}},
        else: {:cont, {size + byte_size(cp), [cp | acc]}}
    end)
    |> elem(1)
    |> Enum.reverse()
    |> IO.iodata_to_binary()
    |> Kernel.<>("...")
  end

  @doc """
  Apply the `:on_fail` / `:on_temperror` policy from `opts` against a
  result. Returns `:cont` to continue or `{:halt, reason}`.
  """
  @spec apply_policy(method(), result(), keyword()) :: :cont | {:halt, term()}
  def apply_policy(method, :fail, opts) do
    case Keyword.get(opts, :on_fail, :pass_through) do
      :pass_through -> :cont
      :reject -> {:halt, {:auth_rejected, method, :fail}}
      other -> raise ArgumentError, "Invalid :on_fail value #{inspect(other)} for #{method}"
    end
  end

  def apply_policy(method, :temperror, opts) do
    case Keyword.get(opts, :on_temperror, :pass_through) do
      :pass_through -> :cont
      :tempfail -> {:halt, {:auth_deferred, method}}
      :reject -> {:halt, {:auth_rejected, method, :temperror}}
      other -> raise ArgumentError, "Invalid :on_temperror value #{inspect(other)} for #{method}"
    end
  end

  def apply_policy(_method, _result, _opts), do: :cont

  @doc """
  Format a halt reason produced by `apply_policy/3` into an SMTP reply line.
  """
  @spec format_reason(term()) :: String.t() | nil
  def format_reason({:auth_rejected, method, :fail}),
    do: "550 5.7.1 Message rejected: #{method} verification failed"

  def format_reason({:auth_rejected, method, :temperror}),
    do: "550 5.7.1 Message rejected: #{method} verification error"

  def format_reason({:auth_deferred, method}),
    do: "451 4.7.1 #{method} verification temporarily unavailable, try again later"

  def format_reason(_), do: nil

  @doc false
  def log(method, result, meta) do
    ctx =
      [
        meta[:from] && "from=#{meta[:from]}",
        meta[:ip] && "ip=#{format_ip(meta[:ip])}"
      ]
      |> Enum.reject(&is_nil/1)
      |> Enum.join(" ")

    extra = if ctx == "", do: "", else: " " <> ctx

    case result do
      r when r in [:fail, :temperror, :permerror] ->
        Logger.warning("[auth] method=#{method} result=#{r}#{extra}")

      r when r in [:softfail, :neutral, :policy] ->
        Logger.info("[auth] method=#{method} result=#{r}#{extra}")

      _ ->
        Logger.debug("[auth] method=#{method} result=#{result}#{extra}")
    end
  end

  defp format_ip({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
  defp format_ip(ip) when is_tuple(ip), do: ip |> :inet.ntoa() |> to_string()
  defp format_ip(ip) when is_binary(ip), do: ip
  defp format_ip(_), do: "?"
end
