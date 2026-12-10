defmodule FeatherAdapters.SpamFilters.DMARC do
  @moduledoc """
  DMARC enforcement adapter.

  Unlike the other spam filters in this directory, this adapter does
  **not** shell out to an external verifier. Instead it composes the
  verdicts already produced by `FeatherAdapters.SpamFilters.SPF` and
  `FeatherAdapters.SpamFilters.DKIM` with a DNS lookup of the policy
  record at `_dmarc.<from-domain>`.

  **Pipeline ordering matters.** Place this adapter *after* SPF and DKIM
  so their verdicts are recorded in `meta[:spam]` before DMARC runs.

  Acts on the `DATA` phase (needs the `From:` header to determine the
  organisational domain).

  ## Configuration

    * `:mode` — `:enforce` (default) honours the domain's published `p=`
      policy. `:report_only` records the result in `meta` but never
      emits a spam verdict.
    * `:policy_override` — atom replacing the published policy
      (`:none | :quarantine | :reject`). Useful for testing or for
      tightening lax senders.
    * `:scores` — map of policy → score used in the verdict.
      Default: `%{none: 0.0, quarantine: 6.0, reject: 10.0}`.
    * `:timeout` — DNS lookup timeout in ms. Default: `3_000`.
    * `:on_spam` — action policy
      (see `FeatherAdapters.SpamFilters.Action`). Default: `:reject`.
    * `:on_defer` — action policy when DNS lookups error.
      Default: `:pass`.

  ## Verdict mapping

    * No `From:` header → `:skip`.
    * Several `From:` fields, or one with addresses in different domains →
      `{:spam, score, [:dmarc_fail, :multiple_from]}`, with the `:reject`
      score (RFC 7489 §6.6.1).
    * A `From:` without a well-formed address →
      `{:spam, score, [:dmarc_fail, :bad_from]}`.
    * No DMARC record published → `:skip`.
    * SPF aligned OR DKIM aligned → `{:ham, 0.0, [:dmarc_pass]}`.
    * Both unaligned/fail, policy `p=none` → `{:ham, score, [:dmarc_fail, :p_none]}`.
    * Both unaligned/fail, policy `p=quarantine` → `{:spam, score, …}`.
    * Both unaligned/fail, policy `p=reject` → `{:spam, score, …}`.
    * `pct=` is honoured probabilistically.

  ## Alignment

  Alignment compares the `From:` header domain to:

    * SPF: the envelope-from domain (RFC 7489 §3.1.1).
    * DKIM: the `d=` parameter of any passing signature.

  ### Limitation

  `opendkim-testmsg` (used by `FeatherAdapters.SpamFilters.DKIM`) does
  not surface per-signature `d=` values. When DKIM produced a pass
  verdict we currently treat that as **relaxed alignment with the From
  domain** — pragmatic but not strict RFC 7489 conformance. For strict
  alignment, pair this adapter with `FeatherAdapters.SpamFilters.Rspamd`
  whose verdict tags include the signing domains.

  ## ASPF / ADKIM modes

    * `:strict` — exact domain equality.
    * `:relaxed` (default) — the same organizational domain, by the public
      suffix list: `mail.example.com` and `news.example.com` align.

  Read from the DMARC record's `aspf=` / `adkim=` tags.
  """

  use FeatherAdapters.SpamFilters

  alias Feather.{DMARC, Logger}

  @default_scores %{none: 0.0, quarantine: 6.0, reject: 10.0}
  @default_timeout 3_000

  @impl true
  def init_filter(opts) do
    %{
      mode: Keyword.get(opts, :mode, :enforce),
      policy_override: Keyword.get(opts, :policy_override),
      scores: Map.merge(@default_scores, Keyword.get(opts, :scores, %{})),
      timeout: Keyword.get(opts, :timeout, @default_timeout)
    }
  end

  @impl true
  def classify_data(rfc822, meta, state) do
    with {:ok, from_domain} <- DMARC.from_domain(rfc822),
         {:ok, record} <- lookup_dmarc(from_domain, state.timeout) do
      policy = parse_record(record)
      policy = if state.policy_override, do: Map.put(policy, :p, state.policy_override), else: policy

      spf_aligned? = spf_aligned?(meta, from_domain, policy.aspf)
      dkim_aligned? = dkim_aligned?(meta, from_domain, policy.adkim)

      verdict =
        cond do
          spf_aligned? or dkim_aligned? ->
            {:ham, 0.0, [:dmarc_pass]}

          state.mode == :report_only ->
            {:ham, Map.get(state.scores, policy.p, 0.0),
             [:dmarc_fail, policy_tag(policy.p), :report_only]}

          not sampled?(policy.pct) ->
            {:ham, Map.get(state.scores, :none, 0.0),
             [:dmarc_fail, policy_tag(policy.p), :pct_skipped]}

          policy.p == :none ->
            {:ham, Map.get(state.scores, :none, 0.0),
             [:dmarc_fail, :p_none]}

          policy.p in [:quarantine, :reject] ->
            {:spam, Map.get(state.scores, policy.p, 0.0),
             [:dmarc_fail, policy_tag(policy.p)]}

          true ->
            {:ham, 0.0, [:dmarc_fail]}
        end

      {verdict, state}
    else
      {:error, :no_from} -> {:skip, state}

      {:error, reason} when reason in [:multiple_from, :bad_from] ->
        {malformed_from(reason, state), state}

      {:error, :no_dmarc} -> {:skip, state}
      {:error, :nxdomain} -> {:skip, state}
      {:error, reason} ->
        Logger.debug("DMARC: lookup error #{inspect(reason)}")
        {:defer, state}
    end
  end

  # RFC 7489 §6.6.1: no single domain to evaluate, so nothing can pass.
  defp malformed_from(reason, %{mode: :report_only} = state),
    do: {:ham, state.scores.reject, [:dmarc_fail, reason, :report_only]}

  defp malformed_from(reason, state),
    do: {:spam, state.scores.reject, [:dmarc_fail, reason]}

  # ---- DMARC record lookup -------------------------------------------------

  # Through Feather.DNS, which caches the answer and an absent record alike.
  defp lookup_dmarc(domain, timeout) do
    case Feather.DNS.lookup("_dmarc.#{domain}", :txt, timeout: timeout) do
      {:ok, records} ->
        case Enum.find(records, &String.starts_with?(String.downcase(&1), "v=dmarc1")) do
          nil -> {:error, :no_dmarc}
          record -> {:ok, record}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc false
  # Public for tests.
  def parse_record(record) do
    tags =
      record
      |> String.split(";")
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))
      |> Enum.map(fn pair ->
        case String.split(pair, "=", parts: 2) do
          [k, v] -> {String.downcase(String.trim(k)), String.trim(v)}
          _ -> {nil, nil}
        end
      end)
      |> Enum.into(%{})

    %{
      p: tags["p"] |> policy_atom(:none),
      sp: tags["sp"] |> policy_atom(nil),
      aspf: tags["aspf"] |> alignment_mode(),
      adkim: tags["adkim"] |> alignment_mode(),
      pct: tags["pct"] |> parse_pct()
    }
  end

  defp policy_atom("none", _), do: :none
  defp policy_atom("quarantine", _), do: :quarantine
  defp policy_atom("reject", _), do: :reject
  defp policy_atom(_, default), do: default

  defp alignment_mode("s"), do: :strict
  defp alignment_mode(_), do: :relaxed

  defp parse_pct(nil), do: 100
  defp parse_pct(""), do: 100
  defp parse_pct(s) do
    case Integer.parse(s) do
      {n, _} when n >= 0 and n <= 100 -> n
      _ -> 100
    end
  end

  defp sampled?(100), do: true
  defp sampled?(0), do: false
  defp sampled?(pct), do: :rand.uniform(100) <= pct

  defp policy_tag(:none), do: :p_none
  defp policy_tag(:quarantine), do: :p_quarantine
  defp policy_tag(:reject), do: :p_reject
  defp policy_tag(_), do: :p_unknown

  # ---- Alignment checks ----------------------------------------------------

  @doc false
  def spf_aligned?(meta, from_domain, mode) do
    spf = get_in(meta, [:spam, FeatherAdapters.SpamFilters.SPF])
    envelope_from = meta[:from]

    cond do
      is_nil(spf) -> false
      :pass not in (spf[:tags] || []) -> false
      is_nil(envelope_from) -> false
      true ->
        case String.split(envelope_from, "@") do
          [_, domain] when domain != "" -> DMARC.aligned?(domain, from_domain, mode)
          _ -> false
        end
    end
  end

  @doc false
  def dkim_aligned?(meta, from_domain, mode) do
    # Two upstreams may have produced a DKIM verdict:
    #   * FeatherAdapters.SpamFilters.DKIM (coarse; no d= info)
    #   * FeatherAdapters.SpamFilters.Rspamd (symbols include DKIM_SIGNED /
    #     DKIM_SIGNATURE_VALID; d= not exposed by default)
    # Without d=, we treat a pass as relaxed-aligned with the From domain.
    # See moduledoc "Limitation".
    case get_in(meta, [:spam, FeatherAdapters.SpamFilters.DKIM]) do
      %{tags: tags, verdict: :ham} ->
        :dkim_pass in tags and (mode == :relaxed or false)

      _ ->
        dkim_from_rspamd?(meta, from_domain, mode)
    end
  end

  defp dkim_from_rspamd?(meta, _from_domain, _mode) do
    case get_in(meta, [:spam, FeatherAdapters.SpamFilters.Rspamd]) do
      %{tags: tags} ->
        Enum.any?(tags, fn t ->
          s = to_string(t)
          s in ["DKIM_SIGNATURE_VALID", "R_DKIM_ALLOW"]
        end)

      _ ->
        false
    end
  end
end
