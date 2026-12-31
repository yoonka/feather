defmodule FeatherAdapters.Transformers.SigningKey do
  @moduledoc false
  # Key loading shared by DKIMSigner and ARCSealer.

  alias Feather.DKIM.{Crypto, Key}

  @doc "Reads and decodes the PEM key at `path`."
  def load(path, _encrypted) when not is_binary(path), do: {:error, :not_a_path}

  def load(path, encrypted) do
    with {:ok, pem} <- File.read(path) do
      case Key.load_private(pem, password(encrypted)) do
        {:ok, key} -> {:ok, key}
        {:error, :key_too_short} -> {:error, :key_too_short}
        {:error, _} -> {:error, :invalid_key}
      end
    end
  end

  @doc """
  The path, for the log, but never key material: PEM text given in place
  of a path stays out of the log, and so does a value that isn't a string.
  """
  def label(path) when is_binary(path) do
    if String.printable?(path) and byte_size(path) <= 4096 and
         not String.contains?(path, ["\n", "-----BEGIN"]),
       do: path,
       else: "the configured :private_key (not a file path)"
  end

  def label(_path), do: "the configured :private_key (not a string)"

  # The passphrase may arrive wrapped by Feather.Secret, as a string or
  # charlist, or (as earlier docs showed) in a one-element tuple.
  defp password(encrypted) do
    case Feather.Secret.reveal(encrypted) do
      {password} -> password
      password -> password
    end
  end

  @doc "`:ok` when `algorithm` is nil or matches the key."
  def check_algorithm(nil, _key), do: :ok

  def check_algorithm(algorithm, key) do
    if Crypto.algorithm_for(key) == algorithm, do: :ok, else: {:error, :algorithm_mismatch}
  end

  @doc "A log-friendly description of a signing error."
  def describe(:not_a_path), do: ":private_key must be the path of a PEM file"
  def describe(:key_too_short), do: "the RSA key is under 1024 bits, which verifiers refuse"
  def describe(:invalid_key), do: "the key could not be read (wrong passphrase or format?)"
  def describe(:algorithm_mismatch), do: ":algorithm does not match the key type"
  def describe(:no_from), do: "the message has no From field"

  def describe(:chain_changed),
    do:
      "the ARC chain does not verify now; put AuthResults.ARC in the pipeline " <>
        "to verify it on arrival"

  def describe(reason) when is_atom(reason) do
    case reason |> :file.format_error() |> to_string() do
      "unknown POSIX error" <> _ -> reason |> Atom.to_string() |> String.replace("_", " ")
      text -> text
    end
  end

  def describe(reason), do: inspect(reason)
end
