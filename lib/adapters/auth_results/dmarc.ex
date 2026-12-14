defmodule FeatherAdapters.AuthResults.DMARC do
  @moduledoc """
  RFC 7489 DMARC evaluator — composes the SPF and DKIM entries already
  recorded on `meta[:auth_results]` with the policy published at
  `_dmarc.<from-domain>` and records its own auth-results entry.

  **Pipeline ordering matters.** Place this adapter *after*
  `FeatherAdapters.AuthResults.SPF` and `FeatherAdapters.AuthResults.DKIM`
  so their entries are present when DMARC runs.

  Acts at the `DATA` phase.

  ## Configuration

    * `:policy_override` — `:none | :quarantine | :reject` to override
      the published `p=` policy (testing).
    * `:timeout` — DNS timeout in ms. Default: `3_000`.
    * `:on_fail` — `:pass_through` (default) or `:reject`. Reject only
      fires when the verdict is `:fail` AND the published policy is
      `p=reject`. `p=quarantine` is recorded but does not reject.
      `:reject` also refuses a message whose From names no single domain:
      several From fields, addresses in different domains, or a malformed
      address (RFC 7489 §6.6.1). These are recorded as `permerror`.
    * `:on_temperror` — `:pass_through` (default), `:tempfail`, or `:reject`.
      Applies when the policy record cannot be looked up, and to a message
      that fails under `p=reject` when a DKIM key or SPF lookup that could
      have made it pass failed (RFC 7489 §11.2: `temperror`). In the
      second case `on_fail: :reject` gives a 451 even with
      `:pass_through`, or a forger could get past it by naming a
      subdomain whose DNS is broken.
    * `:trusted_arc_sealers` — domains whose ARC seal you trust, e.g.
      `["google.com", "lists.example.org"]`. Default `[]`: no override.
      See *Trusted ARC sealers* below.

  ## Recorded properties

    * `header.from` — the From header domain.
    * `reason` — on a failure waived for a trusted ARC sealer.

  ## Trusted ARC sealers

  Forwarding and mailing lists break SPF and often DKIM, so legitimate
  mail fails DMARC. When it does, and the message carries a valid ARC
  chain (RFC 8617) in which a sealer you trust recorded `dmarc=pass` for
  the same From domain, and nothing it signed was changed since, the failure is waived: `on_fail: :reject` does
  not reject it. The result is still recorded as `dmarc=fail`, which is
  what DMARC found, with the sealer named:

      dmarc=fail reason="trusted ARC sealer lists.example.org (i=1) recorded dmarc=pass"
        header.from=example.com

  and `meta[:dmarc_override]` holds the `Feather.ARC.Set` relied on. See
  `Feather.ARC.trusted_dmarc_pass/3` for the exact rule.

  The chain comes from `meta[:arc]`: place
  `FeatherAdapters.AuthResults.ARC` before this adapter. Without it the
  chain is validated here, only when DMARC fails.

  When a key of the chain could not be looked up, and the failure might
  otherwise be waived, `on_fail: :reject` gives a 451.

  List only intermediaries you know: a trusted sealer can make any
  message it handled pass your DMARC check.
  """

  @behaviour FeatherAdapters.Adapter

  alias Feather.{ARC, DMARC, Logger}
  alias FeatherAdapters.AuthResults

  @default_timeout 3_000

  @impl true
  def init_session(opts) do
    %{
      timeout: Keyword.get(opts, :timeout, @default_timeout),
      policy_override: Keyword.get(opts, :policy_override),
      trusted_arc_sealers: Feather.ARC.trusted_sealers!(Keyword.get(opts, :trusted_arc_sealers, [])),
      lookup: Keyword.get(opts, :lookup, &lookup_dmarc/2),
      arc_opts:
        [timeout: Keyword.get(opts, :timeout, @default_timeout)] ++
          Keyword.take(opts, [:resolver]),
      opts: opts
    }
  end

  @impl true
  def data(rfc822, meta, state) do
    with {:ok, from_domain} <- DMARC.from_domain(rfc822),
         {:ok, record} <- state.lookup.(from_domain, state.timeout) do
      policy = parse_record(record)

      policy =
        if state.policy_override, do: Map.put(policy, :p, state.policy_override), else: policy

      # :pass, :temperror or :fail
      result =
        with spf when spf != :pass <- spf_alignment(meta, from_domain, policy.aspf),
             :fail <- dkim_alignment(meta, from_domain, policy.adkim),
             do: spf

      override =
        if result == :pass, do: :error, else: arc_override(rfc822, meta, from_domain, state)

      properties =
        case override do
          {:ok, set} -> [{"reason", override_reason(set)}, {"header.from", from_domain}]
          _ -> [{"header.from", from_domain}]
        end

      meta = AuthResults.record(meta, :dmarc, result, properties)
      AuthResults.log(:dmarc, result, meta)

      case override do
        {:ok, set} ->
          Logger.info("AuthResults.DMARC: #{from_domain} failed; waived, #{override_reason(set)}")
          {:ok, Map.put(meta, :dmarc_override, set), state}

        _ ->
          case policy.p == :reject and enforce(result, override, state.opts) do
            {:halt, reason} -> {:halt, reason, state}
            _ -> {:ok, meta, state}
          end
      end
    else
      {:error, :no_from} ->
        {:ok, AuthResults.record(meta, :dmarc, :permerror, []), state}

      {:error, reason} when reason in [:multiple_from, :bad_from] ->
        meta = AuthResults.record(meta, :dmarc, :permerror, [])
        AuthResults.log(:dmarc, :permerror, meta)

        case AuthResults.apply_policy(:dmarc, :fail, state.opts) do
          :cont -> {:ok, meta, state}
          {:halt, halt_reason} -> {:halt, halt_reason, state}
        end

      {:error, :no_dmarc} ->
        {:ok, AuthResults.record(meta, :dmarc, :none, []), state}

      {:error, :nxdomain} ->
        {:ok, AuthResults.record(meta, :dmarc, :none, []), state}

      {:error, reason} ->
        Logger.debug("AuthResults.DMARC: lookup error #{inspect(reason)}")
        meta = AuthResults.record(meta, :dmarc, :temperror, [])
        AuthResults.log(:dmarc, :temperror, meta)

        case AuthResults.apply_policy(:dmarc, :temperror, state.opts) do
          :cont -> {:ok, meta, state}
          {:halt, halt_reason} -> {:halt, halt_reason, state}
        end
    end
  end

  @impl true
  def format_reason(reason), do: AuthResults.format_reason(reason) || inspect(reason)

  # A rejection must not be for good when the message may yet pass.
  # :error is no override, :temperror one that could not be checked.
  defp enforce(:temperror, _override, opts) do
    with :cont <- AuthResults.apply_policy(:dmarc, :temperror, opts),
         {:halt, _} <- AuthResults.apply_policy(:dmarc, :fail, opts),
         do: {:halt, {:auth_deferred, :dmarc}}
  end

  defp enforce(result, :temperror, opts) do
    with {:halt, _} <- AuthResults.apply_policy(:dmarc, result, opts),
         do: {:halt, {:auth_deferred, :dmarc}}
  end

  defp enforce(result, :error, opts), do: AuthResults.apply_policy(:dmarc, result, opts)

  # ---- Trusted ARC sealers -------------------------------------------------

  defp arc_override(_rfc822, _meta, _from_domain, %{trusted_arc_sealers: []}), do: :error

  defp arc_override(rfc822, meta, from_domain, state) do
    chain = meta[:arc] || ARC.verify(rfc822, state.arc_opts)
    ARC.trusted_dmarc_pass(chain, state.trusted_arc_sealers, from_domain)
  end

  defp override_reason(set),
    do: "trusted ARC sealer #{set.seal_domain} (i=#{set.instance}) recorded dmarc=pass"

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
      aspf: tags["aspf"] |> alignment_mode(),
      adkim: tags["adkim"] |> alignment_mode()
    }
  end

  defp policy_atom("none", _), do: :none
  defp policy_atom("quarantine", _), do: :quarantine
  defp policy_atom("reject", _), do: :reject
  defp policy_atom(_, default), do: default

  defp alignment_mode("s"), do: :strict
  defp alignment_mode(_), do: :relaxed

  # ---- Alignment checks ----------------------------------------------------

  defp spf_alignment(meta, from_domain, mode) do
    with %{result: result, properties: props} when result in [:pass, :temperror] <-
           List.first(entries(meta, :spf)),
         {_, mailfrom} <- List.keyfind(props, "smtp.mailfrom", 0),
         [_, domain] <- String.split(mailfrom, "@"),
         true <- DMARC.aligned?(domain, from_domain, mode) do
      result
    else
      _ -> :fail
    end
  end

  # AuthResults.DKIM records one entry per signature; any passing
  # signature whose d= aligns with the From domain is enough
  # (RFC 7489 §4.2).
  @doc false
  @spec dkim_alignment(map(), String.t(), :strict | :relaxed) :: :pass | :temperror | :fail
  def dkim_alignment(meta, from_domain, mode) do
    results =
      for %{result: result, properties: props} when result in [:pass, :temperror] <-
            entries(meta, :dkim),
          {_, d} <- [List.keyfind(props, "header.d", 0)],
          DMARC.aligned?(d, from_domain, mode),
          do: result

    cond do
      :pass in results -> :pass
      :temperror in results -> :temperror
      true -> :fail
    end
  end

  defp entries(meta, method) do
    case meta[:auth_results] do
      list when is_list(list) -> Enum.filter(list, fn e -> e.method == method end)
      _ -> []
    end
  end
end
