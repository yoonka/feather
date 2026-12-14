defmodule FeatherAdapters.OpenDKIMTestmsg do
  @moduledoc """
  **Deprecated.** The `opendkim-testmsg` verifier that
  `FeatherAdapters.AuthResults.DKIM` and `FeatherAdapters.SpamFilters.DKIM`
  used before Feather had its own DKIM implementation (`Feather.DKIM`).

  It is still used when an adapter is configured with
  `verifier: :opendkim`, or with a `:bin` option and no `:verifier`, so
  existing configurations keep working. It will be removed in a future
  release; switch to the default built-in verifier.

  Its limits are why it is deprecated: it gives one overall pass or fail
  for the whole message, with no per-signature domain, selector or
  reason, and it needs the OpenDKIM toolkit installed.
  """

  alias Feather.Logger

  @default_bin "opendkim-testmsg"
  @default_timeout 10_000

  @doc """
  Whether an adapter's options select this verifier.
  """
  @spec selected?(keyword()) :: boolean()
  def selected?(opts) do
    case Keyword.get(opts, :verifier) do
      :opendkim ->
        true

      :builtin ->
        false

      nil ->
        Keyword.has_key?(opts, :bin)

      other ->
        raise ArgumentError, "invalid :verifier #{inspect(other)}; use :builtin or :opendkim"
    end
  end

  @doc """
  The verifier settings from an adapter's options.
  """
  @spec config(keyword()) :: %{bin: String.t(), timeout: pos_integer()}
  def config(opts) do
    %{
      bin: Keyword.get(opts, :bin, @default_bin),
      timeout: Keyword.get(opts, :timeout, @default_timeout)
    }
  end

  @doc """
  Logs, once per adapter per node, that the adapter uses this deprecated
  verifier.
  """
  @spec warn_deprecated(module()) :: :ok
  def warn_deprecated(adapter) do
    key = {__MODULE__, :warned, adapter}

    unless :persistent_term.get(key, false) do
      :persistent_term.put(key, true)

      Logger.warning(
        "#{inspect(adapter)}: the opendkim-testmsg verifier (verifier: :opendkim / :bin) " <>
          "is deprecated and will be removed; remove those options to use the built-in " <>
          "verifier (Feather.DKIM)"
      )
    end

    :ok
  end

  @doc """
  Runs `opendkim-testmsg` on the message. Returns `:pass` (every
  signature verified), `:none` (no signature), `:fail`, or `:temperror`
  (the binary is missing or crashed).
  """
  @spec verify(binary(), %{bin: String.t()}, String.t()) :: :pass | :fail | :none | :temperror
  def verify(rfc822, %{bin: bin_name}, log_prefix) do
    case System.find_executable(bin_name) do
      nil ->
        Logger.warning("#{log_prefix}: #{bin_name} not found on PATH")
        :temperror

      bin ->
        run(bin, rfc822, bin_name, log_prefix)
    end
  end

  defp run(bin, rfc822, bin_name, log_prefix) do
    with {:ok, tmp} <- Briefly.create() do
      try do
        :ok = File.write!(tmp, rfc822)
        cmd = "#{shell_escape(bin)} < #{shell_escape(tmp)}"

        try do
          {output, exit_code} =
            System.cmd("sh", ["-c", cmd], stderr_to_stdout: true, env: [])

          classify(output, exit_code)
        catch
          kind, reason ->
            Logger.warning("#{log_prefix}: #{bin_name} crashed (#{kind}): #{inspect(reason)}")
            :temperror
        end
      after
        _ = File.rm(tmp)
      end
    else
      err ->
        Logger.warning("#{log_prefix}: tempfile creation failed: #{inspect(err)}")
        :temperror
    end
  end

  defp classify(_output, 0), do: :pass

  defp classify(output, _nonzero) do
    if String.contains?(String.downcase(output), "no signature"), do: :none, else: :fail
  end

  @doc """
  `header.d` / `header.s` of the first `DKIM-Signature:` field, which is
  all this verifier can report. `:none` when there is no such field; an
  empty list when it cannot be read.
  """
  @spec first_signature_properties(binary()) :: [{String.t(), String.t()}] | :none
  def first_signature_properties(rfc822) do
    fields =
      rfc822 |> Feather.DKIM.Message.parse() |> Feather.DKIM.Message.fields("dkim-signature")

    with [field | _] <- fields,
         {:ok, tags} <- Feather.DKIM.TagList.parse(Feather.DKIM.Message.value(field)) do
      [
        tags["d"] && {"header.d", Feather.DKIM.TagList.strip_fws(tags["d"])},
        tags["s"] && {"header.s", Feather.DKIM.TagList.strip_fws(tags["s"])}
      ]
      |> Enum.reject(&is_nil/1)
    else
      [] -> :none
      _ -> []
    end
  end

  defp shell_escape(value) do
    str = to_string(value)

    if Regex.match?(~r/\A[A-Za-z0-9_@%+=:,.\/-]+\z/, str) do
      str
    else
      "'" <> String.replace(str, "'", "'\\''") <> "'"
    end
  end
end
