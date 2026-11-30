defmodule Feather.FeatherMailServer do
  alias Feather.Logger

  def start do
    options = Application.get_env(:feather, :smtp_server)


      case options == nil do
        true ->
          Logger.error("No smtp_server configuration found")

          raise "No smtp_server configuration found"
        false ->


          name = options[:name]
          port = options[:port]
          address = options[:address]

          case :gen_smtp_server.start(
                 name |> String.to_atom(),
                 Feather.Session,
                 listener_options(options)
               ) do
            {:ok, _pid} ->
              Logger.info("#{name} started on #{address |> format_address}:#{port}")
              :ok

            {error, reason} ->
              Logger.error(
                "#{name} failed to start on #{address |> format_address}:#{port} with #{inspect(reason)}"
              )

              {:error, error, reason}
          end
        end
  end

  def stop do
    :gen_smtp_server.stop(Session)
  end

  @doc """
  The options passed to `:gen_smtp_server.start/3`.

  With `protocol: :ssl` (implicit TLS, port 465) the listener itself does the
  TLS handshake, and gen_smtp gives it only `ranch_opts: %{socket_opts: ...}`.
  The certificate is configured once, in `sessionoptions: [tls_options: ...]`,
  as for STARTTLS, so those options are passed to the listener as well. Keys
  already in `socket_opts` win.
  """
  def listener_options(options) do
    if options[:protocol] == :ssl do
      tls_options = get_in(options, [:sessionoptions, :tls_options]) || []
      ranch_opts = Keyword.get(options, :ranch_opts, %{})
      socket_opts = Map.get(ranch_opts, :socket_opts, [])

      inherited =
        Enum.reject(tls_options, fn
          {key, _} -> List.keymember?(socket_opts, key, 0)
          _ -> true
        end)

      Keyword.put(options, :ranch_opts, Map.put(ranch_opts, :socket_opts, inherited ++ socket_opts))
    else
      options
    end
  end

  defp format_address({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
  defp format_address(address), do: address
end
