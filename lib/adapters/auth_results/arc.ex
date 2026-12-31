defmodule FeatherAdapters.AuthResults.ARC do
  @moduledoc """
  RFC 8617 ARC validator — records the Chain Validation Status on
  `meta[:auth_results]` for rendering by
  `FeatherAdapters.Transformers.AuthenticationResults`, and the whole
  chain on `meta[:arc]`.

  Acts at the `DATA` phase. Validation is done by `Feather.ARC`.

  ## Why

  SPF breaks when a message is forwarded, and DKIM breaks when an
  intermediary such as a mailing list changes it. ARC lets each
  intermediary record the authentication results it saw and seal them,
  so the final receiver can see that the message *was* authenticated
  before it was forwarded or changed, and by whom that is vouched for.

  ## Configuration

    * `:timeout` — DNS timeout in ms for key lookups. Default: `5_000`.

  ## Recorded entry

  One `arc` entry (RFC 8617 §6, §10):

    * `arc=pass header.oldest-pass=0 smtp.remote-ip=192.0.2.1`
    * `arc=fail reason="seal 2 bad signature" smtp.remote-ip=…`
    * `arc=none` when the message has no ARC header fields

  `header.oldest-pass` is the oldest instance whose
  ARC-Message-Signature still validates, 0 when all do. Only the ten sets
  below the newest are checked; when a longer chain validates in all of
  them, the property is left out.

  For setup, see the [ARC how-to](set_up_arc.html).

  ## `meta[:arc]`

  The `Feather.ARC.Result`, with every `Feather.ARC.Set` (who sealed
  it, and the authentication results it recorded). Later stages can use
  it for local policy: the DMARC adapters' `:trusted_arc_sealers` option
  waives a DMARC failure when a trusted intermediary recorded a pass.
  `FeatherAdapters.Transformers.ARCSealer` reads it to add the next set
  without validating the chain a second time.

  ## No reject

  This adapter never rejects. RFC 8617 §5.2 requires a failed chain to
  be treated the same as no chain, so a failure is only recorded; how
  much a passing chain counts is up to the policy that reads it.

  ## Pipeline placement

  Before `FeatherAdapters.AuthResults.DMARC`, and before any
  transformer that removes `ARC-*` header fields. A border MTA must
  keep the incoming `ARC-*` fields (see `HeaderSanitizer`): stripping
  them breaks the chain for every later hop.
  """

  @behaviour FeatherAdapters.Adapter

  alias Feather.ARC
  alias FeatherAdapters.AuthResults

  @default_timeout 5_000

  @impl true
  def init_session(opts) do
    %{
      verify_opts:
        [timeout: Keyword.get(opts, :timeout, @default_timeout)] ++
          Keyword.take(opts, [:resolver, :now]),
      opts: opts
    }
  end

  @impl true
  def data(rfc822, meta, state) do
    result = ARC.verify(rfc822, state.verify_opts)

    meta =
      meta
      |> AuthResults.record(:arc, result.result, properties(result, meta[:ip]))
      |> Map.put(:arc, result)

    AuthResults.log(:arc, result.result, meta)

    {:ok, meta, state}
  end

  @impl true
  def format_reason(reason), do: AuthResults.format_reason(reason) || inspect(reason)

  @doc false
  # The A-R properties for a chain result; also used by ARCSealer.
  def properties(%ARC.Result{result: :none}, _ip), do: []

  def properties(%ARC.Result{} = result, ip) do
    [
      result.result == :fail && {"reason", reason_text(result.reason)},
      result.result == :pass && result.oldest_pass &&
        {"header.oldest-pass", Integer.to_string(result.oldest_pass)},
      remote_ip(ip) && {"smtp.remote-ip", remote_ip(ip)}
    ]
    |> Enum.filter(&is_tuple/1)
  end

  @doc false
  def reason_text({:ams_invalid, reason}), do: "message signature " <> words(reason)
  def reason_text({:seal_invalid, i, reason}), do: "seal #{i} " <> words(reason)
  def reason_text({kind, reason}) when is_atom(kind), do: words(kind) <> " " <> words(reason)
  def reason_text(reason), do: words(reason)

  defp words(reason) when is_atom(reason),
    do: reason |> Atom.to_string() |> String.replace("_", " ")

  defp words(reason), do: inspect(reason)

  defp remote_ip(ip) when is_tuple(ip), do: ip |> :inet.ntoa() |> to_string()
  defp remote_ip(ip) when is_binary(ip), do: ip
  defp remote_ip(_), do: nil
end
