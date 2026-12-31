defmodule FeatherAdapters.Transformers.ARCSealer do
  @moduledoc """
  Adds an ARC Set (RFC 8617) to messages Feather passes on, using
  `Feather.ARC.seal/2`.

  For setup with keys and DNS, see the [ARC how-to](set_up_arc.html)
  and `config/examples/arc_gateway.exs`.

  ## Why

  When Feather forwards or changes mail (an alias that forwards
  off-site, a list, a footer), the next receiver's SPF check sees
  Feather's IP, not the author's, and changed content breaks the
  author's DKIM signature. DMARC then fails for legitimate mail. The ARC
  Set records what Feather saw on arrival (SPF, DKIM, DMARC, ARC
  results), signs the message as it leaves, and seals the chain, so the
  next receiver can see the mail passed when it reached Feather and
  decide whether to trust that.

  Sealing is always safe (§5.1.5): a correct ARC Set never harms an
  existing chain, and receivers that do not use ARC ignore it.

  ## Options

    * `:authserv_id` *(required)* — the authserv-id written in the
      `ARC-Authentication-Results`, normally the same as the
      `FeatherAdapters.Transformers.AuthenticationResults` one
    * `:domain`, `:selector` *(required)* — `d=` and `s=` of the AMS and
      seal. The key is published at `{selector}._domainkey.{domain}`,
      like a DKIM key (it may be the DKIM key)
    * `:private_key` *(required)* — path to the PEM key: RSA or Ed25519.
      RSA is the safe choice: Ed25519 ARC is not yet widely supported
    * `:encrypted` — passphrase of an encrypted key
    * `:algorithm` — `:rsa_sha256` or `:ed25519_sha256`, as a check on
      the key type
    * `:headers`, `:oversign`, `:canonicalization` — what the AMS signs,
      see `Feather.ARC.seal/2`
    * `:timeout` — DNS timeout in ms when the chain must be validated
      here (see below). Default 5000

  ## What goes in the set

    * The AAR holds `meta[:auth_results]`, rendered by
      `FeatherAdapters.AuthResults.payload/2`: the same text as the
      `Authentication-Results:` header Feather adds
    * `cv=` is the chain status from `meta[:arc]`, set by
      `FeatherAdapters.AuthResults.ARC` on arrival. Use that adapter:
      without it, or when the ARC fields changed since, the chain is
      validated here, on the message as the transformers left it, and any
      change they made breaks it. A chain that fails here is not sealed
    * A message whose newest seal says `cv=fail` is not sealed: once
      broken, a chain is not continued (§5.1.3)

  ## Example

      {FeatherAdapters.Delivery.MXDelivery,
       transformers: [
         {FeatherAdapters.Transformers.DKIMSigner,
          selector: "mail", domain: "example.com",
          private_key: "/etc/feather/dkim/mail.pem"},
         {FeatherAdapters.Transformers.ARCSealer,
          authserv_id: "mx.example.com",
          selector: "arc", domain: "example.com",
          private_key: "/etc/feather/dkim/arc.pem"}
       ]}

  ## Placement

  Last in `:transformers`, after `DKIMSigner` and after anything that
  changes the message: the AMS signs the message as it leaves, and
  RFC 8617 §5.1 requires every change, DKIM signing included, to happen
  before sealing. Use it on the hop that sends mail on to another
  domain; sealing mail delivered to a local mailbox gains nothing.

  When sealing fails (key unreadable, no `From:`), the error is logged
  and the message goes out unsealed.
  """

  alias Feather.ARC
  alias Feather.DKIM.Message
  alias Feather.Logger
  alias FeatherAdapters.AuthResults
  alias FeatherAdapters.Transformers.SigningKey

  @default_timeout 5_000

  def transform_data(raw, meta, _state, opts) do
    key_path = Keyword.fetch!(opts, :private_key)

    with {:ok, key} <- SigningKey.load(key_path, Keyword.get(opts, :encrypted)),
         :ok <- SigningKey.check_algorithm(Keyword.get(opts, :algorithm), key),
         {:ok, chain, entries} <- chain_and_entries(raw, meta, opts),
         {:ok, sealed} <- ARC.seal(raw, seal_opts(opts, key, chain, entries)) do
      {sealed, meta}
    else
      {:error, :chain_failed} ->
        Logger.info("ARC: not sealing; the chain is already marked failed")
        {raw, meta}

      # Any sender can send a broken chain, so this is no error of ours.
      {:error, :chain_changed} ->
        Logger.info("ARC: not sealing: #{SigningKey.describe(:chain_changed)}")
        {raw, meta}

      {:error, reason} ->
        not_sealing(key_path, SigningKey.describe(reason))
        {raw, meta}
    end
  rescue
    # Without the exception's message or stack trace: either may hold the
    # key or the message.
    e ->
      not_sealing(Keyword.get(opts, :private_key), "#{inspect(e.__struct__)} raised")
      {raw, meta}
  end

  defp not_sealing(key_path, why) do
    Logger.error("ARC: not sealing with #{SigningKey.label(key_path)}: #{why}")
  end

  # The chain AuthResults.ARC validated on arrival. Without it, or when
  # the ARC fields changed since, a fresh check, recorded as the arc=
  # result. That check sees the message as the transformers left it, so a
  # failure may be their doing: don't put it on record as the sender's.
  defp chain_and_entries(raw, meta, opts) do
    entries = meta[:auth_results] || []
    message = Message.parse(raw)
    arrived = meta[:arc]

    if arrived && ARC.unchanged?(arrived, message) do
      {:ok, arrived, entries}
    else
      chain = ARC.verify(message, verify_opts(opts))

      if chain.result == :fail do
        {:error,
         if(chain.reason == :chain_marked_failed, do: :chain_failed, else: :chain_changed)}
      else
        entry = %{
          method: :arc,
          result: chain.result,
          properties: AuthResults.ARC.properties(chain, meta[:ip])
        }

        {:ok, chain, Enum.reject(entries, &(&1.method == :arc)) ++ [entry]}
      end
    end
  end

  defp seal_opts(opts, key, chain, entries) do
    [
      domain: Keyword.fetch!(opts, :domain),
      selector: Keyword.fetch!(opts, :selector),
      private_key: key,
      authentication_results: AuthResults.payload(Keyword.fetch!(opts, :authserv_id), entries),
      chain: chain
    ] ++ Keyword.take(opts, [:headers, :oversign, :canonicalization]) ++ verify_opts(opts)
  end

  defp verify_opts(opts),
    do:
      [timeout: Keyword.get(opts, :timeout, @default_timeout)] ++ Keyword.take(opts, [:resolver])
end
