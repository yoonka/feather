defmodule FeatherAdapters.SpamFilters.DMARC do
  @moduledoc """
  DMARC enforcement adapter.

  Composes the SPF verdict from `FeatherAdapters.SpamFilters.SPF` and
  its own DKIM check (`Feather.DKIM`) with a DNS lookup of the policy
  record at `_dmarc.<from-domain>`.

  **Pipeline ordering matters.** Place this adapter *after* SPF so its
  verdict is recorded in `meta[:spam]` before DMARC runs.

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
    * `:timeout` — DNS lookup timeout in ms, for the policy record and
      DKIM keys. Default: `3_000`.
    * `:on_spam` — action policy
      (see `FeatherAdapters.SpamFilters.Action`). Default: `:reject`.
    * `:on_defer` — action policy when the lookup of the policy record
      errors. Default: `:pass`.
    * `:trusted_arc_sealers` — domains whose ARC seal you trust. Default
      `[]`. A failure is waived when a valid ARC chain shows one of them
      recorded `dmarc=pass` for the same From domain (see
      `Feather.ARC.trusted_dmarc_pass/3`). List only intermediaries you
      know: a trusted sealer can make any message it handled pass.

  ## Verdict mapping

    * No `From:` header → `:skip`.
    * Several `From:` fields, or one with addresses in different domains →
      `{:spam, score, [:dmarc_fail, :multiple_from]}`, with the `:reject`
      score (RFC 7489 §6.6.1).
    * A `From:` without a well-formed address →
      `{:spam, score, [:dmarc_fail, :bad_from]}`.
    * No DMARC record published → `:skip`.
    * SPF aligned OR DKIM aligned → `{:ham, 0.0, [:dmarc_pass]}`.
    * Unaligned, but a trusted ARC sealer recorded a pass →
      `{:ham, 0.0, [:dmarc_fail, :arc_override]}`. The chain comes from
      `meta[:arc]` (`FeatherAdapters.AuthResults.ARC`), or is validated
      here.
    * Both unaligned/fail, policy `p=none` → `{:ham, score, [:dmarc_fail, :p_none]}`.
    * Both unaligned/fail, policy `p=quarantine` → `{:spam, score, …}`.
    * Both unaligned/fail, policy `p=reject` → `{:spam, score, …}`.
    * As the last two, but the DKIM key of an aligned signature could not
      be looked up, or SPF had a temporary error for an aligned domain, or a
      key of an ARC chain that might waive the failure was missing for the
      same reason → `{:defer, score, [:dmarc_temperror, …]}`: as
      `:on_spam` says, but a rejection is temporary (451), since the
      check may pass on the next try. `:on_defer` does not apply:
      with `:pass`, a forger could pick a subdomain whose DNS is broken.
    * `pct=` is honoured probabilistically.

  ## Alignment

  Alignment compares the `From:` header domain to:

    * SPF: the envelope-from domain (RFC 7489 §3.1.1).
    * DKIM: the `d=` of any passing signature (RFC 7489 §3.1.1).

  A signature by some other domain never aligns, however valid: a
  sender who signs with their own domain cannot pass DMARC for a `From:`
  domain they do not control.

  The DKIM signatures are verified here (only when SPF did not already
  align), because the verdict of `FeatherAdapters.SpamFilters.DKIM`
  carries no signing domains. Only those whose `d=` would align are.
  Key lookups are cached, so running both costs little.

  ## ASPF / ADKIM modes

    * `:strict` — exact domain equality.
    * `:relaxed` (default) — the same organizational domain, by the public
      suffix list: `mail.example.com` and `news.example.com` align.

  Read from the DMARC record's `aspf=` / `adkim=` tags.
  """

  use FeatherAdapters.SpamFilters

  alias Feather.{ARC, DMARC, Logger}

  @default_scores %{none: 0.0, quarantine: 6.0, reject: 10.0}
  @default_timeout 3_000

  @impl true
  def init_filter(opts) do
    %{
      mode: Keyword.get(opts, :mode, :enforce),
      policy_override: Keyword.get(opts, :policy_override),
      scores: Map.merge(@default_scores, Keyword.get(opts, :scores, %{})),
      timeout: Keyword.get(opts, :timeout, @default_timeout),
      lookup: Keyword.get(opts, :lookup, &lookup_dmarc/2),
      trusted_arc_sealers: Feather.ARC.trusted_sealers!(Keyword.get(opts, :trusted_arc_sealers, [])),
      dkim_opts:
        [timeout: Keyword.get(opts, :timeout, @default_timeout)] ++
          Keyword.take(opts, [:resolver, :now])
    }
  end

  @impl true
  def classify_data(rfc822, meta, state) do
    with {:ok, from_domain} <- DMARC.from_domain(rfc822),
         {:ok, record} <- state.lookup.(from_domain, state.timeout) do
      policy = parse_record(record)

      policy =
        if state.policy_override, do: Map.put(policy, :p, state.policy_override), else: policy

      # DKIM is verified only when SPF does not already align.
      alignment =
        with spf when spf != :pass <- spf_alignment(meta, from_domain, policy.aspf),
             :fail <- dkim_alignment(rfc822, from_domain, policy.adkim, state.dkim_opts),
             do: spf

      override =
        if alignment == :pass, do: :error, else: arc_override(rfc822, meta, from_domain, state)

      verdict =
        cond do
          alignment == :pass ->
            {:ham, 0.0, [:dmarc_pass]}

          match?({:ok, _}, override) ->
            {:ham, 0.0, [:dmarc_fail, :arc_override]}

          state.mode == :report_only ->
            {:ham, Map.get(state.scores, policy.p, 0.0),
             [:dmarc_fail, policy_tag(policy.p), :report_only]}

          not sampled?(policy.pct) ->
            {:ham, Map.get(state.scores, :none, 0.0),
             [:dmarc_fail, policy_tag(policy.p), :pct_skipped]}

          policy.p == :none ->
            {:ham, Map.get(state.scores, :none, 0.0), [:dmarc_fail, :p_none]}

          policy.p in [:quarantine, :reject] and :temperror in [alignment, override] ->
            {:defer, Map.get(state.scores, policy.p, 0.0),
             [:dmarc_temperror, policy_tag(policy.p)]}

          policy.p in [:quarantine, :reject] ->
            {:spam, Map.get(state.scores, policy.p, 0.0), [:dmarc_fail, policy_tag(policy.p)]}

          true ->
            {:ham, 0.0, [:dmarc_fail]}
        end

      {verdict, state}
    else
      {:error, :no_from} ->
        {:skip, state}

      {:error, reason} when reason in [:multiple_from, :bad_from] ->
        {malformed_from(reason, state), state}

      {:error, :no_dmarc} ->
        {:skip, state}

      {:error, :nxdomain} ->
        {:skip, state}

      {:error, reason} ->
        Logger.debug("DMARC: lookup error #{inspect(reason)}")
        {:defer, state}
    end
  end

  defp arc_override(_rfc822, _meta, _from_domain, %{trusted_arc_sealers: []}), do: :error

  defp arc_override(rfc822, meta, from_domain, state) do
    chain = meta[:arc] || ARC.verify(rfc822, state.dkim_opts)
    ARC.trusted_dmarc_pass(chain, state.trusted_arc_sealers, from_domain)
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
  # Public for tests.
  @spec spf_alignment(map(), String.t(), :strict | :relaxed) :: :pass | :temperror | :fail
  def spf_alignment(meta, from_domain, mode) do
    result =
      case get_in(meta, [:spam, FeatherAdapters.SpamFilters.SPF]) do
        %{verdict: :defer} -> :temperror
        %{tags: tags} -> if :pass in tags, do: :pass, else: :fail
        nil -> :fail
      end

    with true <- result != :fail,
         from when is_binary(from) <- meta[:from],
         [_, domain] when domain != "" <- String.split(from, "@"),
         true <- DMARC.aligned?(domain, from_domain, mode) do
      result
    else
      _ -> :fail
    end
  end

  # Checks only the signatures that would align. Others cannot change the
  # outcome, and must not use up the time for the lookups.
  defp dkim_alignment(rfc822, from_domain, mode, opts) do
    opts = [only_domains: &DMARC.aligned?(&1, from_domain, mode)] ++ opts
    results = rfc822 |> Feather.DKIM.verify(opts) |> Enum.map(& &1.result)

    cond do
      :pass in results -> :pass
      :temperror in results -> :temperror
      true -> :fail
    end
  end
end
