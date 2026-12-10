defmodule Feather.ARC.Set do
  @moduledoc """
  One ARC Set (RFC 8617 §4.2): the `ARC-Authentication-Results`,
  `ARC-Message-Signature` and `ARC-Seal` fields sharing an instance.

    * `:instance` — the `i=` value, 1 for the first intermediary
    * `:cv` — the chain status that intermediary saw (`:none`, `:pass`,
      `:fail`)
    * `:seal_domain` / `:seal_selector` — `d=` / `s=` of the ARC-Seal:
      who vouches for this set
    * `:ams_domain` / `:ams_selector` — `d=` / `s=` of the
      ARC-Message-Signature
    * `:authentication_results` — the AAR payload: the authentication
      results that intermediary recorded, e.g.
      `"mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com"`
    * `:aar_field`, `:ams_field`, `:seal_field` — the exact field texts,
      which a sealer adding the next set signs over
    * `:ams`, `:seal` — the parsed signatures (internal)
  """

  defstruct [
    :instance,
    :cv,
    :seal_domain,
    :seal_selector,
    :ams_domain,
    :ams_selector,
    :authentication_results,
    :aar_field,
    :ams_field,
    :seal_field,
    :ams,
    :seal
  ]

  @type t :: %__MODULE__{
          instance: pos_integer(),
          cv: :none | :pass | :fail,
          seal_domain: String.t(),
          seal_selector: String.t(),
          ams_domain: String.t(),
          ams_selector: String.t(),
          authentication_results: String.t(),
          aar_field: binary(),
          ams_field: binary(),
          seal_field: binary(),
          ams: map() | nil,
          seal: map() | nil
        }
end
