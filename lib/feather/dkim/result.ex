defmodule Feather.DKIM.Result do
  @moduledoc """
  The outcome of verifying one `DKIM-Signature:` field.

    * `:result` — an RFC 8601 DKIM result: `:pass`, `:fail`,
      `:neutral`, `:permerror` or `:temperror`. `:neutral` is a valid
      signature that covers only the start of the body (`l=`): anyone
      may have added the rest
    * `:reason` — why it did not pass (`nil` on pass), e.g.
      `:body_hash_mismatch`, `:bad_signature`, `:signature_expired`,
      `:no_key`, `:unsigned_content`, `:key_revoked`, `:unsupported_algorithm`
    * `:domain`, `:selector`, `:identity` — `d=`, `s=`, `i=`, when they
      could be read
    * `:algorithm` — the signing algorithm, when it could be read
    * `:b` — the first eight characters of `b=` (RFC 6008 `header.b`)
    * `:testing` — the key record has `t=y`: the domain is testing DKIM,
      and RFC 6376 §3.6.1 asks verifiers not to treat failures
      differently from unsigned mail
  """

  defstruct [:result, :reason, :domain, :selector, :identity, :algorithm, :b, testing: false]

  @type t :: %__MODULE__{
          result: :pass | :fail | :neutral | :permerror | :temperror,
          reason: atom() | nil,
          domain: String.t() | nil,
          selector: String.t() | nil,
          identity: String.t() | nil,
          algorithm: Feather.DKIM.Crypto.algorithm() | nil,
          b: String.t() | nil,
          testing: boolean()
        }
end
