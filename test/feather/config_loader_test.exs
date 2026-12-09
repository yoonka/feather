defmodule Feather.ConfigLoaderTest do
  # Changes PATH and an environment variable of the whole VM.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Feather.ConfigLoader

  @env "FILESYSTEM_FSINOTIFY_EXECUTABLE_FILE"

  setup do
    path = System.get_env("PATH")
    env = System.get_env(@env)

    on_exit(fn ->
      System.put_env("PATH", path)
      if env, do: System.put_env(@env, env), else: System.delete_env(@env)
    end)

    System.delete_env(@env)

    empty =
      Path.join(System.tmp_dir!(), "feather-no-inotifywait-#{System.unique_integer([:positive])}")

    File.mkdir_p!(empty)
    on_exit(fn -> File.rm_rf!(empty) end)
    %{empty: empty}
  end

  describe "watcher_unavailable/1" do
    test "on FreeBSD and Linux it needs inotifywait", %{empty: empty} do
      System.put_env("PATH", empty)

      for os <- [:freebsd, :linux] do
        assert ConfigLoader.watcher_unavailable({:unix, os}) =~ "inotifywait not found"
      end
    end

    test "inotifywait on PATH is enough", %{empty: empty} do
      exe = Path.join(empty, "inotifywait")
      File.write!(exe, "#!/bin/sh\n")
      File.chmod!(exe, 0o755)
      System.put_env("PATH", empty)

      assert ConfigLoader.watcher_unavailable({:unix, :freebsd}) == nil
    end

    test "file_system's environment variable is honoured", %{empty: empty} do
      System.put_env("PATH", empty)
      System.put_env(@env, "/usr/local/bin/inotifywait")

      assert ConfigLoader.watcher_unavailable({:unix, :freebsd}) == nil
    end

    test "other systems have their own backends" do
      assert ConfigLoader.watcher_unavailable({:unix, :darwin}) == nil
      assert ConfigLoader.watcher_unavailable({:win32, :nt}) == nil
    end
  end

  describe "apply_log_level!/1" do
    setup do
      level = Logger.level()
      on_exit(fn -> Logger.configure(level: level) end)
    end

    test "without log_level the level is left alone" do
      Logger.configure(level: :notice)
      assert ConfigLoader.apply_log_level!(nil) == :ok
      assert Logger.level() == :notice
    end

    test "log_level sets the logger's level" do
      ConfigLoader.apply_log_level!(:warning)
      assert Logger.level() == :warning
    end

    test "an unknown level is a config error" do
      assert_raise RuntimeError, ~r/Invalid log_level :verbose/, fn ->
        ConfigLoader.apply_log_level!(:verbose)
      end
    end
  end

  describe "validate_pipeline in server.exs" do
    test "off unless set to true" do
      refute ConfigLoader.validate_pipeline?([])
      refute ConfigLoader.validate_pipeline?(validate_pipeline: false)
      assert ConfigLoader.validate_pipeline?(validate_pipeline: true)
    end

    test "anything else stops startup" do
      error =
        assert_raise RuntimeError, fn ->
          ConfigLoader.validate_pipeline?(validate_pipeline: :yes)
        end

      assert error.message =~
               "Invalid validate_pipeline :yes in server.exs: expected true or false"
    end
  end

  describe "pipeline loading" do
    setup do
      dir =
        Path.join(System.tmp_dir!(), "config_loader_test_#{System.unique_integer([:positive])}")

      File.mkdir_p!(dir)
      on_exit(fn -> File.rm_rf!(dir) end)
      %{path: Path.join(dir, "pipeline.exs")}
    end

    @valid "[{FeatherAdapters.Delivery.SimpleRejectDelivery, []}]"
    @misspelled "[{FeatherAdapters.Delivery.LMTPDelivery, transformers: [FeatherAdapters.Transformers.SimpleAliasResolver]}]"

    defp update, do: fn pipeline -> send(self(), {:updated, pipeline}) end

    test "a valid pipeline loads with validation on", %{path: path} do
      File.write!(path, @valid)

      assert ConfigLoader.read_pipeline!(path, true) == [
               {FeatherAdapters.Delivery.SimpleRejectDelivery, []}
             ]
    end

    test "with validation on, an invalid pipeline stops loading, naming the file and the problem",
         %{path: path} do
      File.write!(path, @misspelled)

      error = assert_raise RuntimeError, fn -> ConfigLoader.read_pipeline!(path, true) end
      assert error.message =~ "Invalid Feather pipeline in #{path}"
      assert error.message =~ "FeatherAdapters.Transformers.SimpleAliasResolver does not exist"
    end

    test "with validation off, the pipeline loads as written", %{path: path} do
      File.write!(path, @misspelled)

      assert [{FeatherAdapters.Delivery.LMTPDelivery, _}] =
               ConfigLoader.read_pipeline!(path, false)

      assert ConfigLoader.reload_pipeline(path, false, update()) == :ok
      assert_received {:updated, _}
    end

    test "with validation on, a reload with problems keeps the running pipeline", %{path: path} do
      File.write!(path, @valid)
      assert ConfigLoader.reload_pipeline(path, true, update()) == :ok
      assert_received {:updated, _}

      File.write!(path, @misspelled)

      log =
        capture_log(fn ->
          assert {:error, _} = ConfigLoader.reload_pipeline(path, true, update())
        end)

      assert log =~ "pipeline.exs not reloaded; keeping the running pipeline"
      refute_received {:updated, _}
    end

    test "either way, a reload that does not evaluate keeps the running pipeline", %{path: path} do
      for validate? <- [true, false],
          bad <- ["[{FeatherAdapters.Delivery.LMTPDelivery, ", ":not_a_list"] do
        File.write!(path, bad)

        log =
          capture_log(fn ->
            assert {:error, _} = ConfigLoader.reload_pipeline(path, validate?, update())
          end)

        assert log =~ "pipeline.exs not reloaded; keeping the running pipeline"
        refute_received {:updated, _}
      end
    end
  end
end
