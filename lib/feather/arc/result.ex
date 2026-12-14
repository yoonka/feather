defmodule Feather.ARC.Result do
  @moduledoc """
  The outcome of validating a message's ARC chain (RFC 8617 §5.2).

    * `:result` — the Chain Validation Status: `:none` (no ARC header
      fields), `:pass` or `:fail`
    * `:reason` — why it failed, e.g. `:malformed_chain`, `:bad_cv`,
      `:chain_marked_failed`, `{:ams_invalid, :body_hash_mismatch}`,
      `{:seal_invalid, 2, :bad_signature}`; `nil` otherwise
    * `:instance` — the highest instance, N (`nil` when there is no
      chain or it could not be read)
    * `:oldest_pass` — on pass, the instance of the oldest
      ARC-Message-Signature that still validates, or 0 when all do
      (§5.2 step 5): how far back the message is unchanged. Only the ten
      sets below the newest are examined; when they all validate and
      there are more, it is the lowest of them
    * `:temperror` — the result may be better on another try: a DNS
      failure while fetching a key decided `:result` or `:oldest_pass`
    * `:sets` — the `Feather.ARC.Set`s, oldest first, when the chain's
      structure could be read
  """

  defstruct [:result, :reason, :instance, :oldest_pass, temperror: false, sets: []]

  @type t :: %__MODULE__{
          result: :none | :pass | :fail,
          reason: term(),
          instance: pos_integer() | nil,
          oldest_pass: non_neg_integer() | nil,
          temperror: boolean(),
          sets: [Feather.ARC.Set.t()]
        }
end
