defmodule FeatherAdapters.Access.NullMXSender do
  @moduledoc """
  Refuses mail from a sender whose domain publishes a null MX (RFC 7505).

  A null MX (a single MX record pointing to `.`) says the domain
  accepts no mail. A message from such a domain can never get a
  bounce back, so RFC 7505 §4.2 lets a server refuse it at `MAIL FROM`:

      550 5.7.27 Sender address example.com has null MX

  The null reverse-path (`MAIL FROM:<>`) is always accepted. A sender
  whose MX lookup fails, or whose domain has no MX records or does not
  exist, is accepted: other adapters judge those (see
  `FeatherAdapters.SpamFilters.SPF`). Lookups go through `Feather.DNS`,
  which caches them.

  ## Options

    * `:skip_authenticated` (default `true`): accept authenticated
      senders without a lookup.
    * `:timeout`: milliseconds for the MX lookup (default 5000).

  ## Example

      {FeatherAdapters.Access.NullMXSender, []}
  """

  @behaviour FeatherAdapters.Adapter

  @impl true
  def init_session(opts) do
    %{
      skip_authenticated: Keyword.get(opts, :skip_authenticated, true),
      dns_opts: Keyword.take(opts, [:timeout, :resolver, :cache])
    }
  end

  @impl true
  def mail(from, meta, state) do
    domain = domain_of(from || "")

    cond do
      domain == "" -> {:ok, meta, state}
      state.skip_authenticated and Map.has_key?(meta, :user) -> {:ok, meta, state}
      null_mx?(domain, state.dns_opts) -> {:halt, {:null_mx_sender, domain}, state}
      true -> {:ok, meta, state}
    end
  end

  @impl true
  def format_reason({:null_mx_sender, domain}),
    do: "550 5.7.27 Sender address #{domain} has null MX"

  # After the last @, so a quoted local part holding @ stays whole.
  defp domain_of(address) do
    case String.split(address, "@") do
      [_no_at] -> ""
      parts -> List.last(parts)
    end
  end

  defp null_mx?(domain, dns_opts) do
    case Feather.DNS.lookup(domain, :mx, dns_opts) do
      # RFC 7505 §3: the only MX record, not one among others.
      {:ok, [{_pref, host}]} -> host in ["", "."]
      _ -> false
    end
  end
end
