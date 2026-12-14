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
  alias Feather.Logger
  alias FeatherAdapters.Transformers.SigningKey

  # ---------- Public entry ----------

  def transform_data(raw, meta, _state, opts) do
    key_path = Keyword.fetch!(opts, :private_key)

    with {:ok, key} <- SigningKey.load(key_path, Keyword.get(opts, :encrypted)),
         :ok <- SigningKey.check_algorithm(Keyword.get(opts, :algorithm), key),
         {:ok, signed} <- DKIM.sign(raw, sign_opts(opts, key)) do
      {signed, meta}
    else
      {:error, reason} ->
        not_signing(key_path, SigningKey.describe(reason))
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
    Logger.error("DKIM: not signing with #{SigningKey.label(key_path)}: #{why}")
  end

  defp sign_opts(opts, key) do
    [
      domain: Keyword.fetch!(opts, :domain),
      selector: Keyword.fetch!(opts, :selector),
      private_key: key
    ] ++ Keyword.take(opts, [:canonicalization, :headers])
  end
end
