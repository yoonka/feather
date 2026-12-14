defmodule Feather.DKIM.Crypto do
  @moduledoc """
  Signing algorithms for DKIM and ARC:

    * `rsa-sha256` (RFC 6376 §3.3.1)
    * `ed25519-sha256` (RFC 8463): Ed25519 over the SHA-256 digest of the
      header data.

  `rsa-sha1` is not supported: RFC 8301 §3.1 says verifiers must not
  consider it valid.
  """

  @type algorithm :: :rsa_sha256 | :ed25519_sha256

  @typedoc "A private key, as returned by `Feather.DKIM.Key.load_private/2`."
  @type private_key :: {:rsa, tuple()} | {:ed25519, binary()}

  @typedoc "A public key, as returned by `Feather.DKIM.Key.parse_record/1`."
  @type public_key :: {:rsa, tuple()} | {:ed25519, binary()}

  @doc """
  Parses an `a=` value.
  """
  @spec parse_algorithm(String.t() | nil) :: {:ok, algorithm()} | {:error, :unsupported_algorithm}
  def parse_algorithm(value) when is_binary(value) do
    case String.downcase(value) do
      "rsa-sha256" -> {:ok, :rsa_sha256}
      "ed25519-sha256" -> {:ok, :ed25519_sha256}
      _ -> {:error, :unsupported_algorithm}
    end
  end

  def parse_algorithm(_), do: {:error, :unsupported_algorithm}

  @doc """
  The `a=` name of an algorithm.
  """
  @spec algorithm_name(algorithm()) :: String.t()
  def algorithm_name(:rsa_sha256), do: "rsa-sha256"
  def algorithm_name(:ed25519_sha256), do: "ed25519-sha256"

  @doc """
  The key type (`k=` in a key record) an algorithm needs.
  """
  @spec key_type(algorithm()) :: :rsa | :ed25519
  def key_type(:rsa_sha256), do: :rsa
  def key_type(:ed25519_sha256), do: :ed25519

  @doc """
  The algorithm to sign with for a private key.
  """
  @spec algorithm_for(private_key()) :: algorithm()
  def algorithm_for({:rsa, _}), do: :rsa_sha256
  def algorithm_for({:ed25519, _}), do: :ed25519_sha256

  @doc """
  SHA-256 digest, used for body hashes (`bh=`).
  """
  @spec hash(iodata()) :: binary()
  def hash(data), do: :crypto.hash(:sha256, data)

  @doc """
  Signs `data` (the canonicalized header data) with `key`.
  """
  @spec sign(algorithm(), binary(), private_key()) :: binary()
  def sign(:rsa_sha256, data, {:rsa, key}), do: :public_key.sign(data, :sha256, key)

  def sign(:ed25519_sha256, data, {:ed25519, seed}),
    do: :crypto.sign(:eddsa, :none, hash(data), [seed, :ed25519])

  @doc """
  Verifies `signature` over `data` with `key`. Returns `false` (never
  raises) for a key of the wrong type or a malformed signature.
  """
  @spec verify(algorithm(), binary(), binary(), public_key()) :: boolean()
  def verify(:rsa_sha256, data, signature, {:rsa, key}) do
    :public_key.verify(data, :sha256, signature, key)
  rescue
    _ -> false
  end

  def verify(:ed25519_sha256, data, signature, {:ed25519, pub}) do
    :crypto.verify(:eddsa, :none, hash(data), signature, [pub, :ed25519])
  rescue
    _ -> false
  end

  def verify(_algorithm, _data, _signature, _key), do: false
end
