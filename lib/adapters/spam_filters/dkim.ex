defmodule FeatherAdapters.SpamFilters.DKIM do
  @moduledoc """
  Spam filter that verifies the DKIM signatures on the inbound message,
  using `Feather.DKIM` (in process; no external tool is needed).

  Acts on the `DATA` phase.

  ## Behaviour

    * any signature passes → `{:ham, ham_score, [:dkim_pass]}`
    * no signature → `:skip` (layer DMARC to require alignment)
    * a signature fails (bad signature, body changed, expired) and none
      passes or has a DNS failure → `{:spam, fail_score, [:dkim_fail]}`
    * a DNS failure while fetching a key, and no signature passes →
      `:defer`
    * only unusable signatures (no published key, revoked key,
      unsupported algorithm: `permerror`), or ones that leave out part of
      the body (`l=`: `neutral`) → `:skip`. RFC 6376 §6.1 asks
      verifiers to treat these like unsigned mail.

  A failure under a key marked as testing (`t=y`) is ignored (RFC 6376
  §3.6.1).

  ## Configuration

    * `:verifier` — `:builtin` (default) or `:opendkim`. **`:opendkim`
      is deprecated**: it shells out to `opendkim-testmsg` (see
      `FeatherAdapters.OpenDKIMTestmsg`) and will be removed. It passes
      only when *every* signature verifies, scores any failure as spam,
      and defers when the binary is missing. Setting `:bin` without
      `:verifier` also selects it, so older configurations keep working.
    * `:bin` — *(deprecated, `:opendkim` only)* path to
      `opendkim-testmsg`. Default: `"opendkim-testmsg"`.
    * `:timeout` — how long the key lookups may take, in ms (with `:opendkim`:
      the child-process timeout). Default: `5_000` (`10_000`).
    * `:max_signatures` — signatures checked at most. Default: `10`.
    * `:ham_score` — score on a passing signature. Default: `-1.0`.
    * `:fail_score` — score on a failing signature. Default: `6.0`.
    * `:on_spam` / `:on_defer` — action policy
      (see `FeatherAdapters.SpamFilters.Action`).

  For per-signature results (`d=`, selector, reason) in the message
  headers, use `FeatherAdapters.AuthResults.DKIM` with
  `FeatherAdapters.Transformers.AuthenticationResults`.
  """

  use FeatherAdapters.SpamFilters

  alias FeatherAdapters.{AuthResults, OpenDKIMTestmsg}

  @default_timeout 5_000
  @default_max_signatures 10

  @impl true
  def init_filter(opts) do
    opendkim =
      if OpenDKIMTestmsg.selected?(opts) do
        OpenDKIMTestmsg.warn_deprecated(__MODULE__)
        OpenDKIMTestmsg.config(opts)
      end

    %{
      opendkim: opendkim,
      verify_opts:
        [
          timeout: Keyword.get(opts, :timeout, @default_timeout),
          max_signatures: Keyword.get(opts, :max_signatures, @default_max_signatures)
        ] ++ Keyword.take(opts, [:resolver, :now]),
      ham_score: Keyword.get(opts, :ham_score, -1.0) * 1.0,
      fail_score: Keyword.get(opts, :fail_score, 6.0) * 1.0
    }
  end

  @impl true
  def classify_data(rfc822, _meta, %{opendkim: config} = state) when is_map(config) do
    {rfc822 |> OpenDKIMTestmsg.verify(config, "DKIM") |> verdict(state), state}
  end

  def classify_data(rfc822, _meta, state) do
    verdict =
      rfc822
      |> Feather.DKIM.verify(state.verify_opts)
      |> AuthResults.DKIM.overall()
      |> verdict(state)

    {verdict, state}
  end

  defp verdict(:pass, state), do: {:ham, state.ham_score, [:dkim_pass]}
  defp verdict(:fail, state), do: {:spam, state.fail_score, [:dkim_fail]}
  defp verdict(:temperror, _state), do: :defer
  defp verdict(_none_or_permerror, _state), do: :skip
end
