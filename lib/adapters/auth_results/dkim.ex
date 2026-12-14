defmodule FeatherAdapters.AuthResults.DKIM do
  @moduledoc """
  RFC 6376 DKIM verifier — records the result on `meta[:auth_results]`
  for rendering by
  `FeatherAdapters.Transformers.AuthenticationResults`.

  Acts at the `DATA` phase. Verification is done by `Feather.DKIM`, in
  process; no external tool is needed.

  ## Configuration

    * `:verifier` — `:builtin` (default) or `:opendkim`. **`:opendkim`
      is deprecated**: it shells out to `opendkim-testmsg` (see
      `FeatherAdapters.OpenDKIMTestmsg`), records a single entry with
      only the first signature's `d=` and `s=`, and will be removed.
      Setting `:bin` without `:verifier` also selects it, so older
      configurations keep working.
    * `:bin` — *(deprecated, `:opendkim` only)* path to
      `opendkim-testmsg`. Default: `"opendkim-testmsg"`.
    * `:timeout` — how long the key lookups may take, in ms (with `:opendkim`:
      the child-process timeout). Default: `5_000` (`10_000`).
    * `:max_signatures` — signatures checked at most. Default: `10`.
    * `:on_fail` — `:pass_through` (default) or `:reject`.
    * `:on_temperror` — `:pass_through` (default), `:tempfail`, or `:reject`.

  ## Recorded entries

  One `dkim` entry per `DKIM-Signature:` field (RFC 8601 §2.7.1), top
  first, or a single `dkim=none` when the message is unsigned. Each
  carries:

    * `reason` — why a signature did not pass, e.g. `"body hash mismatch"`
    * `header.d` — signing domain (`d=`)
    * `header.s` — selector (`s=`)
    * `header.b` — the first eight characters of `b=`, telling apart
      signatures from the same domain (RFC 6008)

  `FeatherAdapters.AuthResults.DMARC` reads the `header.d` of passing
  entries for alignment.

  ## On-fail policy

  The policy acts on the message as a whole: it passes when any
  signature passes. Otherwise a DNS failure is handled by
  `:on_temperror`, since the signature may pass on a later try, and
  failing that a `fail` result rejects under `on_fail: :reject`.
  A signature whose key is marked as testing (`t=y`) is never the
  reason for a reject (RFC 6376 §3.6.1). A `permerror` (an unusable
  signature, such as one with no published key) never rejects either:
  RFC 6376 §6.1 asks verifiers to treat it like an unsigned message. Nor
  does a `neutral`, a signature that leaves out part of the body (`l=`).
  """

  @behaviour FeatherAdapters.Adapter

  alias Feather.DKIM.Result
  alias FeatherAdapters.{AuthResults, OpenDKIMTestmsg}

  @default_timeout 5_000
  @default_max_signatures 10

  @impl true
  def init_session(opts) do
    if OpenDKIMTestmsg.selected?(opts) do
      OpenDKIMTestmsg.warn_deprecated(__MODULE__)
      %{opendkim: OpenDKIMTestmsg.config(opts), opts: opts}
    else
      builtin_state(opts)
    end
  end

  defp builtin_state(opts) do
    %{
      verify_opts:
        [
          timeout: Keyword.get(opts, :timeout, @default_timeout),
          max_signatures: Keyword.get(opts, :max_signatures, @default_max_signatures)
        ] ++ Keyword.take(opts, [:resolver, :now]),
      opts: opts
    }
  end

  @impl true
  def data(rfc822, meta, %{opendkim: config} = state) do
    {result, properties} =
      case OpenDKIMTestmsg.first_signature_properties(rfc822) do
        :none -> {:none, []}
        props -> {OpenDKIMTestmsg.verify(rfc822, config, "AuthResults.DKIM"), props}
      end

    meta = AuthResults.record(meta, :dkim, result, properties)
    AuthResults.log(:dkim, result, meta)
    policy(result, meta, state)
  end

  def data(rfc822, meta, state) do
    results = Feather.DKIM.verify(rfc822, state.verify_opts)

    meta =
      case results do
        [] ->
          AuthResults.record(meta, :dkim, :none, [])

        _ ->
          Enum.reduce(results, meta, fn r, acc ->
            AuthResults.record(acc, :dkim, r.result, properties(r))
          end)
      end

    overall = overall(results)
    AuthResults.log(:dkim, overall, meta)
    policy(overall, meta, state)
  end

  defp policy(result, meta, state) do
    case AuthResults.apply_policy(:dkim, result, state.opts) do
      :cont -> {:ok, meta, state}
      {:halt, reason} -> {:halt, reason, state}
    end
  end

  @impl true
  def format_reason(reason), do: AuthResults.format_reason(reason) || inspect(reason)

  @doc false
  # The result the on-fail policy acts on: pass if any signature passes,
  # else the most serious remaining problem.
  @spec overall([Result.t()]) :: AuthResults.result()
  def overall(results) do
    counted = Enum.reject(results, &(&1.testing and &1.result == :fail))
    found = MapSet.new(counted, & &1.result)

    cond do
      :pass in found -> :pass
      # Before :fail, as the signature may yet pass when tried again.
      :temperror in found -> :temperror
      :fail in found -> :fail
      :neutral in found -> :neutral
      :permerror in found -> :permerror
      true -> :none
    end
  end

  defp properties(%Result{} = r) do
    # The reason comes first (RFC 8601 §2.2).
    [
      r.reason && {"reason", reason_text(r)},
      r.domain && {"header.d", r.domain},
      r.selector && {"header.s", r.selector},
      r.b && {"header.b", r.b}
    ]
    |> Enum.reject(&(&1 in [nil, false]))
  end

  defp reason_text(%Result{reason: reason, testing: testing}) do
    text = reason |> Atom.to_string() |> String.replace("_", " ")
    if testing, do: text <> " (testing key)", else: text
  end
end
