defmodule Feather.ConfigLoaderTest do
  # Changes PATH and an environment variable of the whole VM.
  use ExUnit.Case, async: false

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
    empty = Path.join(System.tmp_dir!(), "feather-no-inotifywait-#{System.unique_integer([:positive])}")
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
end
