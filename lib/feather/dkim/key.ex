defmodule Feather.DKIM.Key do
  @moduledoc """
  DKIM keys: loading private keys for signing, and fetching and parsing
  the public key records published at `<selector>._domainkey.<domain>`
  (RFC 6376 §3.6). ARC (RFC 8617) publishes its keys the same way.

  ## Private keys

  `load_private/2` takes a PEM string. RSA keys may be PKCS#1
  (`BEGIN RSA PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`), optionally
  encrypted; Ed25519 keys are PKCS#8. `ed25519_private/1` takes a raw
  32-byte Ed25519 seed (RFC 8463 publishes its test key that way).

  ## Public key lookup

  `fetch/3` queries DNS for the TXT record. The resolver can be replaced
  with the `:resolver` option, a function taking the record name and
  returning:

    * `{:ok, [txt_record]}` — each record's strings already joined;
    * `{:error, :no_key}` — no such name or no TXT record;
    * `{:error, :temperror}` — DNS failed and may succeed later.

  The default resolver is `Feather.DNS`, which caches answers for the
  record's TTL (at most an hour) and "no key" for at most a minute.
  """

  alias Feather.DKIM.{Crypto, TagList}

  @ed25519_oid {1, 3, 101, 112}
  @min_rsa_bits 1024
  @max_cache_ttl 3600
  @negative_cache_ttl 60
  @default_timeout 5_000

  defstruct [:type, :key, hashes: nil, services: ["*"], flags: []]

  @typedoc """
  A parsed key record.

    * `:type` — `:rsa` or `:ed25519` (`k=`)
    * `:key` — the public key, as `Feather.DKIM.Crypto` uses it
    * `:hashes` — acceptable hash algorithms (`h=`), or `nil` for any
    * `:services` — service types (`s=`)
    * `:flags` — `t=` flags, e.g. `["y"]` (testing) or `["s"]` (strict
      identity)
  """
  @type t :: %__MODULE__{
          type: :rsa | :ed25519,
          key: Crypto.public_key(),
          hashes: [String.t()] | nil,
          services: [String.t()],
          flags: [String.t()]
        }

  @type resolver :: (String.t() -> {:ok, [String.t()]} | {:error, :no_key | :temperror})

  # ---- Private keys ---------------------------------------------------------

  @doc """
  Loads a private key from PEM text. `password` decrypts an encrypted key.
  """
  @spec load_private(binary(), String.t() | charlist() | nil) ::
          {:ok, Crypto.private_key()} | {:error, atom()}
  def load_private(pem, password \\ nil) when is_binary(pem) do
    with [entry | _] <- :public_key.pem_decode(pem),
         {:ok, decoded} <- decode_entry(entry, password) do
      classify_private(decoded)
    else
      [] -> {:error, :invalid_key}
      {:error, _} = err -> err
    end
  rescue
    _ -> {:error, :invalid_key}
  end

  defp decode_entry(entry, nil), do: {:ok, :public_key.pem_entry_decode(entry)}

  defp decode_entry(entry, password),
    do: {:ok, :public_key.pem_entry_decode(entry, to_charlist(password))}

  # A key this module's verifier would refuse is not used to sign either.
  defp classify_private(key) when elem(key, 0) == :RSAPrivateKey do
    if elem(key, 2) >= Bitwise.bsl(1, @min_rsa_bits - 1),
      do: {:ok, {:rsa, key}},
      else: {:error, :key_too_short}
  end

  defp classify_private(key) when elem(key, 0) == :ECPrivateKey do
    case elem(key, 3) do
      {:namedCurve, @ed25519_oid} -> ed25519_private(elem(key, 2))
      _ -> {:error, :unsupported_key_type}
    end
  end

  defp classify_private(_), do: {:error, :unsupported_key_type}

  @doc """
  Builds an Ed25519 private key from its raw 32-byte seed.
  """
  @spec ed25519_private(binary()) :: {:ok, Crypto.private_key()} | {:error, :invalid_key}
  def ed25519_private(seed) when byte_size(seed) == 32, do: {:ok, {:ed25519, seed}}
  def ed25519_private(_), do: {:error, :invalid_key}

  @doc """
  The public key record (`v=DKIM1; k=...; p=...`) to publish for a
  private key.
  """
  @spec record(Crypto.private_key()) :: String.t()
  def record({:rsa, key}) do
    pub = {:RSAPublicKey, elem(key, 2), elem(key, 3)}
    der = :public_key.der_encode(:SubjectPublicKeyInfo, spki(pub))
    "v=DKIM1; k=rsa; p=" <> Base.encode64(der)
  end

  def record({:ed25519, seed}) do
    {pub, _} = :crypto.generate_key(:eddsa, :ed25519, seed)
    "v=DKIM1; k=ed25519; p=" <> Base.encode64(pub)
  end

  defp spki(rsa_pub) do
    {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, {1, 2, 840, 113_549, 1, 1, 1}, <<5, 0>>},
     :public_key.der_encode(:RSAPublicKey, rsa_pub)}
  end

  # ---- Public key records ---------------------------------------------------

  @doc """
  Parses a key record. Errors:

    * `:key_revoked` — empty `p=` (RFC 6376 §3.6.1)
    * `:key_syntax` — not a tag list, wrong `v=`, missing `p=`, bad base64
      or key encoding
    * `:unsupported_key_type` — `k=` other than `rsa` or `ed25519`
    * `:key_too_short` — RSA key under 1024 bits (RFC 8301 §3.2)
  """
  @spec parse_record(String.t()) :: {:ok, t()} | {:error, atom()}
  def parse_record(txt) do
    with {:ok, tags} <- tag_list(txt),
         :ok <- check_version(tags["v"], txt),
         {:ok, type} <- key_type(tags["k"]),
         {:ok, p} <- fetch_p(tags),
         {:ok, key} <- decode_public(type, p) do
      {:ok,
       %__MODULE__{
         type: type,
         key: key,
         hashes: tags["h"] && colon_list(tags["h"]),
         services: if(tags["s"], do: colon_list(tags["s"]), else: ["*"]),
         flags: if(tags["t"], do: colon_list(tags["t"]), else: [])
       }}
    end
  end

  defp tag_list(txt) do
    case TagList.parse(txt) do
      {:ok, tags} -> {:ok, tags}
      {:error, _} -> {:error, :key_syntax}
    end
  end

  # v= is optional, but must come first when present (RFC 6376 §3.6.1).
  defp check_version(nil, _txt), do: :ok

  defp check_version("DKIM1", txt) do
    if Regex.match?(~r/\A[ \t\r\n]*v[ \t\r\n]*=/, txt), do: :ok, else: {:error, :key_syntax}
  end

  defp check_version(_, _txt), do: {:error, :key_syntax}

  defp key_type(nil), do: {:ok, :rsa}

  defp key_type(k) do
    case String.downcase(k) do
      "rsa" -> {:ok, :rsa}
      "ed25519" -> {:ok, :ed25519}
      _ -> {:error, :unsupported_key_type}
    end
  end

  defp fetch_p(tags) do
    case Map.fetch(tags, "p") do
      :error ->
        {:error, :key_syntax}

      {:ok, p} ->
        case TagList.strip_fws(p) do
          "" -> {:error, :key_revoked}
          b64 -> with :error <- Base.decode64(b64), do: {:error, :key_syntax}
        end
    end
  end

  defp decode_public(:ed25519, bin) when byte_size(bin) == 32, do: {:ok, {:ed25519, bin}}
  defp decode_public(:ed25519, _), do: {:error, :key_syntax}

  defp decode_public(:rsa, der) do
    key =
      try do
        :public_key.pem_entry_decode({:SubjectPublicKeyInfo, der, :not_encrypted})
      rescue
        # Some publishers put a bare PKCS#1 RSAPublicKey in p=.
        _ -> :public_key.der_decode(:RSAPublicKey, der)
      end

    case key do
      {:RSAPublicKey, n, _e} ->
        if n >= Bitwise.bsl(1, @min_rsa_bits - 1),
          do: {:ok, {:rsa, key}},
          else: {:error, :key_too_short}

      _ ->
        {:error, :key_syntax}
    end
  rescue
    _ -> {:error, :key_syntax}
  end

  defp colon_list(value) do
    value
    |> String.split(":")
    |> Enum.map(&(&1 |> TagList.strip_fws() |> String.downcase()))
    |> Enum.reject(&(&1 == ""))
  end

  @doc """
  Whether a key record may be used to verify a signature made with
  `algorithm` for email (`k=`, `h=` and `s=` tags).
  """
  @spec usable?(t(), Crypto.algorithm()) :: boolean()
  def usable?(%__MODULE__{} = key, algorithm) do
    key.type == Crypto.key_type(algorithm) and
      (is_nil(key.hashes) or "sha256" in key.hashes) and
      Enum.any?(key.services, &(&1 in ["*", "email"]))
  end

  # ---- Lookup ---------------------------------------------------------------

  @doc """
  Fetches and parses the key record for `selector` at `domain`.

  Options:

    * `:resolver` — see the module doc. Default: DNS with caching.
    * `:timeout` — how long the default resolver may take, in ms.
      Default: #{@default_timeout}.
    * `:deadline` — the `System.monotonic_time(:millisecond)` after which
      nothing is sent to DNS: a key is taken from the cache, or is
      `:temperror`. A lookup near it is cut short. For a caller that
      fetches several keys.

  Errors are those of `parse_record/1`, plus `:no_key`, `:temperror`
  and `:bad_selector` (the name is not a valid DNS name).
  """
  @spec fetch(String.t(), String.t(), keyword()) :: {:ok, t()} | {:error, atom()}
  def fetch(domain, selector, opts \\ []) do
    with {:ok, name} <- record_name(domain, selector),
         {:ok, records} <- resolve(name, opts) do
      first_valid(records)
    end
  end

  @doc """
  The DNS name of a key record: `<selector>._domainkey.<domain>`.
  """
  @spec record_name(String.t(), String.t()) :: {:ok, String.t()} | {:error, :bad_selector}
  def record_name(domain, selector) do
    name = "#{selector}._domainkey.#{domain}" |> String.downcase()

    if valid_dns_name?(name), do: {:ok, name}, else: {:error, :bad_selector}
  end

  defp valid_dns_name?(name) do
    byte_size(name) <= 253 and
      name
      |> String.split(".")
      |> Enum.all?(&Regex.match?(~r/\A[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\z/, &1))
  end

  defp resolve(name, opts) do
    timeout = min(Keyword.get(opts, :timeout, @default_timeout), time_left(opts[:deadline]))

    cond do
      resolver = opts[:resolver] -> if timeout > 0, do: resolver.(name), else: {:error, :temperror}
      timeout > 0 -> dns_txt(name, timeout)
      true -> dns_txt(name, 0, fn _name, _type, _timeout -> {:error, :timeout} end)
    end
  end

  # Any integer sorts before :infinity.
  defp time_left(nil), do: :infinity
  defp time_left(deadline), do: deadline - System.monotonic_time(:millisecond)

  # A name may carry several TXT records; RFC 6376 §3.6.2.2 leaves the
  # choice to the verifier. Use the first that parses, else report the
  # first error.
  defp first_valid([]), do: {:error, :no_key}

  defp first_valid(records) do
    results = Enum.map(records, &parse_record/1)
    Enum.find(results, &match?({:ok, _}, &1)) || hd(results)
  end

  # ---- Default resolver -----------------------------------------------------

  # Through Feather.DNS, which caches the answer and bounds its cache.
  # Past the deadline `resolver` sends nothing, so only a cached answer
  # comes back.
  defp dns_txt(name, timeout, resolver \\ nil) do
    opts = [timeout: timeout, max_ttl: @max_cache_ttl, max_negative_ttl: @negative_cache_ttl]
    opts = if resolver, do: [{:resolver, resolver} | opts], else: opts

    case Feather.DNS.lookup(name, :txt, opts) do
      {:ok, []} -> {:error, :no_key}
      {:ok, records} -> {:ok, records}
      {:error, :nxdomain} -> {:error, :no_key}
      {:error, _} -> {:error, :temperror}
    end
  end
end
