defmodule Feather.ConfigLoader do
  @moduledoc """
  Loads and validates Feather config from the configured directory and applies it:

      Application.put_env(:feather, :smtp_server, server_opts ++ [pipeline: pipeline_opts])

  - Reads the config directory from `Application.get_env(:feather, :config_folder)`,
    which is set in `config/runtime.exs` (with OS-specific defaults and/or overrides).
  - With `validate_pipeline: true` in `server.exs`, checks `pipeline.exs`
    with `Feather.PipelineValidator`: at startup an invalid pipeline stops
    Feather, listing every problem; a hot reload with problems is refused.
    Off by default.
  - Hot-reloads `pipeline.exs` on change. A reload that fails (the file
    does not evaluate, or validation is on and the pipeline is invalid)
    is logged and the running pipeline is kept.
  - Logs a restart hint when `server.exs` changes.
  """

  use GenServer
  alias Feather.Logger

  @server_file "server.exs"
  @pipeline_file "pipeline.exs"

  ## Public API

  def start_link(_args), do: GenServer.start_link(__MODULE__, [], name: __MODULE__)

  @impl true
  def init(_args) do
    dir = config_dir!()
    Logger.info(" Loading Feather config from: #{dir}")
    load!()
    watch_dir!(dir)
    {:ok, nil}
  end

  def load! do
    load_server_config!()
    load_pipeline_config!()
  end

  ## Internal

  # Pull the folder decided by runtime.exs (don’t look at System env here)
  defp config_dir! do
    case Application.get_env(:feather, :config_folder) do
      nil ->
        # Provide a clear, actionable error if runtime.exs didn’t set it
        raise """
        Missing :config_folder for :feather.
        Ensure config/runtime.exs sets:

            config :feather, :config_folder, "/usr/local/etc/feather" # FreeBSD
            # or "/etc/feather" on Linux, or an override via env/file

        """

      dir when is_binary(dir) ->
        if File.dir?(dir) do
          dir
        else
          raise """
           Config directory does not exist: #{dir}
          Create it and place #{@server_file} and #{@pipeline_file} inside.
          """
        end
    end
  end

  defp server_path, do: Path.join(config_dir!(), @server_file)
  defp pipeline_path, do: Path.join(config_dir!(), @pipeline_file)

  defp load_server_config! do
    path = ensure_exists!(server_path(), "server")
    Logger.info("📄 Loading server config: #{path}")

    server_opts = eval_keyword!(path, "server")
    apply_log_level!(server_opts[:log_level])
    validate_pipeline?(server_opts)
    Application.put_env(:feather, :smtp_server, server_opts)
  end

  @log_levels [:emergency, :alert, :critical, :error, :warning, :notice, :info, :debug]

  # `log_level:` in server.exs sets the level of Elixir's logger (and with it
  # gen_smtp's), overriding FEATHER_LOG_LEVEL (config/runtime.exs).
  @doc false
  def apply_log_level!(nil), do: :ok

  def apply_log_level!(level) when level in @log_levels do
    Elixir.Logger.configure(level: level)
  end

  def apply_log_level!(other) do
    raise "Invalid log_level #{inspect(other)} in #{@server_file}: expected one of #{inspect(@log_levels)}"
  end

  @doc false
  # `validate_pipeline:` in server.exs turns on Feather.PipelineValidator
  # for pipeline.exs. Off unless set to true.
  def validate_pipeline?(server_opts) do
    case server_opts[:validate_pipeline] do
      nil ->
        false

      value when is_boolean(value) ->
        value

      other ->
        raise "Invalid validate_pipeline #{inspect(other)} in #{@server_file}: expected true or false"
    end
  end

  defp validate_pipeline_enabled? do
    validate_pipeline?(Application.get_env(:feather, :smtp_server) || [])
  end

  defp load_pipeline_config! do
    path = ensure_exists!(pipeline_path(), "pipeline")
    Logger.info("📄 Loading pipeline config: #{path}")

    path
    |> read_pipeline!(validate_pipeline_enabled?())
    |> Feather.PipelineManager.update_pipeline()
  end

  @doc false
  # Evaluates the pipeline file and, when `validate?`, validates it;
  # raises on any problem.
  def read_pipeline!(path, validate?) do
    pipeline = eval_keyword!(path, "pipeline")

    case validate? && Feather.PipelineValidator.validate(pipeline) do
      result when result in [false, :ok] ->
        pipeline

      {:error, problems} ->
        raise """
        Invalid Feather pipeline in #{path}:
        #{Enum.map_join(problems, "\n", &("  * " <> &1))}
        """
    end
  end

  @doc false
  # A hot reload: on any problem, log it and keep the running pipeline.
  # Raising here would crash this process, and its restart would fail on
  # the same file.
  def reload_pipeline(
        path,
        validate? \\ validate_pipeline_enabled?(),
        update \\ &Feather.PipelineManager.update_pipeline/1
      ) do
    path |> read_pipeline!(validate?) |> update.()
    :ok
  rescue
    error ->
      message = Exception.message(error)
      Logger.error("#{@pipeline_file} not reloaded; keeping the running pipeline. #{message}")
      {:error, message}
  end

  defp ensure_exists!(path, which) do
    unless File.exists?(path) do
      raise """
      Could not load Feather #{which} config: file not found at
         #{path}

      Expected files in #{config_dir!()}:
        - #{@server_file}   (applied on boot; restart required on change)
        - #{@pipeline_file} (hot-reloaded on change)
      """
    end

    path
  end

  defp eval_keyword!(path, which) do
    case Code.eval_file(path) do
      {opts, _bindings} when is_list(opts) ->
        opts

      {other, _} ->
        raise """
        Invalid Feather #{which} config in #{path}
        Expected a keyword list, got:

            #{inspect(other, pretty: true, limit: :infinity)}
        """

      _ ->
        raise "Unexpected return value when evaluating #{path}"
    end
  end

  ## File watcher

  defp watch_dir!(dir) do
    case watcher_unavailable() do
      nil ->
        start_watcher(dir)

      reason ->
        # Without a watcher, file_system itself logs an error and a warning on
        # every start; hot reload is optional, so one line is enough.
        Logger.info(
          "Config hot reload is not available (#{reason}); restart Feather to apply changes to #{@pipeline_file}."
        )
    end
  end

  defp start_watcher(dir) do
    case FileSystem.start_link(
           dirs: [dir],
           name: :feather_config_watcher
         ) do
      {:ok, pid} ->
        case FileSystem.subscribe(pid) do
          :ok -> :ok
        end

      _ ->
        Logger.warning("Failed to start config file watcher. Hot reloading will not be supported")
    end
  end

  @doc false
  # file_system watches through inotifywait (inotify-tools) on Linux and the
  # BSDs; FreeBSD has inotify(2) since 15.0, and sysutils/inotify-tools
  # provides the command. Look it up the way file_system does: its
  # environment variable, its config, then PATH.
  def watcher_unavailable(os_type \\ :os.type()) do
    case os_type do
      {:unix, os} when os in [:linux, :freebsd, :dragonfly, :openbsd] ->
        if inotifywait(), do: nil, else: "inotifywait not found, install inotify-tools"

      _ ->
        nil
    end
  end

  defp inotifywait do
    System.get_env("FILESYSTEM_FSINOTIFY_EXECUTABLE_FILE") ||
      Application.get_env(:file_system, :fs_inotify)[:executable_file] ||
      System.find_executable("inotifywait")
  end

  @impl true
  def handle_info({:file_event, _watcher_pid, {path, _events}}, state) do
    case Path.basename(path) do
      @server_file ->
        Logger.info("🔁 #{Path.basename(path)} changed — restart Feather to apply server options.")

      @pipeline_file ->
        Logger.info("🔁 #{Path.basename(path)} changed — reloading pipeline.")
        # Re-evaluate only the pipeline (keeps server options stable until restart)
        reload_pipeline(pipeline_path())

      _ ->
        :ok
    end

    {:noreply, state}
  end

  @impl true
  def handle_info({:file_event, _watcher_pid, :stop}, state) do
    Logger.warning("Config file watcher stopped — hot reload disabled.")
    {:noreply, state}
  end
end
