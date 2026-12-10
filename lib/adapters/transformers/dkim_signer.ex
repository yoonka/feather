defmodule FeatherAdapters.Transformers.DKIMSigner do
  @moduledoc """
  Signs outgoing messages with DKIM (RFC 6376), using `Feather.DKIM`.
  Apply it to the delivery adapter that sends mail out.

  The message itself is not changed: a `DKIM-Signature:` field is added
  at the top and nothing else is re-encoded, so signatures already on
  the message (the author's, when Feather relays or forwards) stay
  valid.

  ## Options

    * `:selector` — DKIM selector (the `s=` tag), e.g. `"mail"` for
      `mail._domainkey.example.com`
    * `:domain` — signing domain (the `d=` tag)
    * `:private_key` — path to the PEM private key: RSA (PKCS#1 or
      PKCS#8) or Ed25519 (PKCS#8). The key type decides the algorithm
    * `:algorithm` — `:rsa_sha256` or `:ed25519_sha256`. Optional; when
      given it must match the key, as a check on the configuration
    * `:encrypted` — passphrase of an encrypted key (optional)
    * `:canonicalization` — `{header, body}`, each `:simple` or
      `:relaxed`. Default: `{:relaxed, :relaxed}`
    * `:headers` — header names to sign. Default: the RFC 6376 §5.4.1
      list (see `Feather.DKIM.sign/2`)

  ## DNS Setup

  Create a TXT record at `{selector}._domainkey.{domain}`. For a key
  file, `Feather.DKIM.Key.record/1` prints the value:

      {:ok, key} = Feather.DKIM.Key.load_private(File.read!("/etc/feather/dkim/private.pem"))
      Feather.DKIM.Key.record(key)
      #=> "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."

  ## Example

      {FeatherAdapters.Transformers.DKIMSigner,
       selector: "mail",
       domain: "example.com",
       private_key: "/etc/feather/dkim/private.pem"}

  ## Notes

  Place it after every transformer that changes the message, since a
  later change would break the signature. When signing fails (key
  unreadable, message without `From:`), the error is logged and the
  message is sent unsigned.
  """

  alias Feather.DKIM
  alias Feather.DKIM.{Crypto, Key}
  alias Feather.Logger

  # ---------- Public entry ----------

  def transform_data(raw, meta, _state, opts) do
    key_path = Keyword.fetch!(opts, :private_key)

    with {:ok, key} <- load_key(key_path, Keyword.get(opts, :encrypted)),
         :ok <- check_algorithm(Keyword.get(opts, :algorithm), key),
         {:ok, signed} <- DKIM.sign(raw, sign_opts(opts, key)) do
      {signed, meta}
    else
      {:error, reason} ->
        not_signing(key_path, describe(reason))
        {raw, meta}
    end
  rescue
    # Without the exception's message or stack trace: either may hold the
    # key or the message.
    e ->
      not_signing(Keyword.get(opts, :private_key), "#{inspect(e.__struct__)} raised")
      {raw, meta}
  end

  defp not_signing(key_path, why) do
    Logger.error("DKIM: not signing with #{key_path}: #{why}")
  end

  defp load_key(path, encrypted) do
    with {:ok, pem} <- File.read(path),
         {:error, _} <- Key.load_private(pem, password(encrypted)) do
      {:error, :invalid_key}
    end
  end

  # The passphrase may arrive wrapped by Feather.Secret, as a string or
  # charlist, or (as earlier docs showed) in a one-element tuple.
  defp password(encrypted) do
    case Feather.Secret.reveal(encrypted) do
      {password} -> password
      password -> password
    end
  end

  defp check_algorithm(nil, _key), do: :ok

  defp check_algorithm(algorithm, key) do
    if Crypto.algorithm_for(key) == algorithm, do: :ok, else: {:error, :algorithm_mismatch}
  end

  defp sign_opts(opts, key) do
    [
      domain: Keyword.fetch!(opts, :domain),
      selector: Keyword.fetch!(opts, :selector),
      private_key: key
    ] ++ Keyword.take(opts, [:canonicalization, :headers])
  end

  defp describe(:invalid_key), do: "the key could not be read (wrong passphrase or format?)"
  defp describe(:algorithm_mismatch), do: ":algorithm does not match the key type"
  defp describe(:no_from), do: "the message has no From field"

  defp describe(reason) when is_atom(reason) do
    case reason |> :file.format_error() |> to_string() do
      "unknown POSIX error" <> _ -> inspect(reason)
      text -> text
    end
  end

  defp describe(reason), do: inspect(reason)
end
