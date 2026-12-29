defmodule FeatherAdapters.Access.Address do
  @moduledoc false
  # Address helpers shared by the access adapters.

  @doc """
  The domain of `address`, lowercased (RFC 5321 §2.4: domains are
  case-insensitive), or `""` when it has none or more than one `@`.
  """
  @spec domain(String.t()) :: String.t()
  def domain(address) do
    case String.split(address, "@") do
      [_local, domain] -> String.downcase(domain)
      _ -> ""
    end
  end

  @doc """
  Whether `address` is the reserved `Postmaster` mailbox without a domain,
  which RFC 5321 §4.5.1 requires every server to accept, in any case.
  """
  @spec postmaster?(String.t()) :: boolean()
  def postmaster?(address), do: String.downcase(address) == "postmaster"

  @doc "Lowercases a list of configured domains into a set."
  @spec domain_set([String.t()]) :: MapSet.t(String.t())
  def domain_set(domains), do: MapSet.new(domains, &String.downcase/1)
end
