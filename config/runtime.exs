import Config

default_folder =
  case :os.type() do
    {:unix, :freebsd} -> "/usr/local/etc/feather"
    {:unix, _linux}   -> "/etc/feather"
    _                 -> "/etc/feather"
  end

config_folder =
  System.get_env("FEATHER_CONFIG_FOLDER") || default_folder

config :feather, :config_folder, config_folder

config :feather, Feather.Logger,
backends: [
  {:console, []},
  {:file, path: "/var/log/feather/feather.log"},
  {:syslog, facility: :mail}
],
level: :info

# Elixir's logger defaults to :debug, which writes a line for every SMTP
# command gen_smtp handles. A release logs at :info unless FEATHER_LOG_LEVEL
# names another level; `log_level:` in server.exs overrides both (see
# Feather.ConfigLoader).
if config_env() == :prod do
  log_level = System.get_env("FEATHER_LOG_LEVEL", "info")

  levels = ~w(emergency alert critical error warning notice info debug)

  unless log_level in levels do
    raise "FEATHER_LOG_LEVEL=#{inspect(log_level)} is not one of: #{Enum.join(levels, ", ")}"
  end

  config :logger, level: String.to_atom(log_level)
end
