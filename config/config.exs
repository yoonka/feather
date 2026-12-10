import Config

# Feather.Logger configuration
config :feather, Feather.Logger,
  backends: [
    :console,
    {:file, path: "/var/log/feather/app.log"}
  ],
  level: :info

# The public suffix list DMARC alignment uses (Feather.DMARC): the copy in
# the package, rather than one downloaded while compiling, so that builds
# are reproducible and work offline.
config :domainatrex, fetch_latest: false
