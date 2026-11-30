defmodule FeatherAdapters.Auth.ZitadelIdP do
  @moduledoc """
  SMTP authentication adapter that uses Zitadel as the identity provider.

  Handles both **human users** (Zitadel password) and **service accounts**
  (Zitadel-issued Personal Access Tokens) over plain `AUTH PLAIN` / `AUTH LOGIN`,
  so any SMTP client works — no XOAUTH2 / OAUTHBEARER support required from
  the client.

  All identity, password, role, and authorization data lives in Zitadel.
  Feather has no local user table.

  ## How it works

  On each `AUTH PLAIN` / `AUTH LOGIN`:

    1. Look up the SASL username in Zitadel (`POST /v2/users`, matched by
       email or loginName) to get the user id and type.
    2. Verify the credential:
       - **human users** → `POST /v2/sessions` with username + password
         (Zitadel's Session API), with a short `lifetime`. The session is
         deleted again right after the check (`DELETE /v2/sessions/{id}`),
         so logins leave no sessions behind. Then, unless
         `:allow_mfa_users` is set, the user's authentication methods
         (`GET /v2/users/{id}/authentication_methods`): a user with a second
         factor is rejected (see MFA below).
       - **machine users** → `GET /oidc/v1/userinfo` with the credential as a
         bearer token (the credential is a Zitadel PAT). Reject if the
         response's `sub` doesn't match the resolved user id. No session is
         created.
    3. Verify project authorization
       (`POST /management/v1/users/grants/_search`): the user must have
       `:required_scope` (default `"mail.access"`) granted on `:project_id`.
    4. (Humans only, optional) check `email.isVerified`.

  Each AUTH costs 2-5 small HTTP calls to Zitadel. Latency is dominated by
  Zitadel's response times, not Feather.

  ## Setup in Zitadel (one time)

    1. **Service user for Feather** — Users → Service Users → New
       (e.g. `feather-session-checker`).
    2. **IAM Manager role** — Settings → Managers → Add Manager (instance
       level) → role `IAM_LOGIN_CLIENT`. This service user is what Feather
       authenticates as for user lookups, session creation and deletion,
       authentication methods, and grant searches.
    3. **PAT for that service user** — Users → Service Users → <user> →
       Personal Access Tokens → New. Save the token. Give it to Feather
       from a file only root and Feather can read, never in a config file
       that is world-readable or committed:

           service_pat: "/usr/local/etc/feather/zitadel.pat" |> File.read!() |> String.trim()

    4. **Project & role** — create a `mail.access` role on the project that
       represents SMTP access. Grant it to each user (human or service)
       allowed to send mail, under **Authorizations**.

  ## Per-account setup

    - **Human user**: existing Zitadel user, role granted on the project.
      They use their Zitadel password as their SMTP password.
    - **Service account** (GitLab, monitoring, cron): create a Service User
      in Zitadel, grant it `mail.access`, mint a PAT, configure the service
      with `username = service-user@<org>.<domain>` and `password = <PAT>`.

  ## Options

    * `:issuer` — (required) base URL of the Zitadel instance.
    * `:service_pat` — (required) PAT for Feather's IAM service user.
    * `:project_id` — (required) Zitadel project ID against which the
      `:required_scope` role is checked.
    * `:required_scope` — (default `"mail.access"`) project role required.
      Set to `nil` to skip the role check (rare; PAT/grant existence is
      then the only authorization signal).
    * `:require_email_verified` — (default `true`) for human users.
      Service accounts skip this check.
    * `:allow_mfa_users` — (default `false`) let a human user with a second
      factor log in with the password alone (see MFA).
    * `:session_lifetime` — (default `60`) seconds; the lifetime of the
      Zitadel session a password check creates, in case deleting it fails.
    * `:req_options` — (default `[]`) extra options for every `Req` request,
      e.g. timeouts or, in tests, an adapter.

  ## Failure reasons

  A rejected AUTH halts with one of the reasons below. The SMTP client only
  ever sees `535 Authentication failed.`; `Feather.Session` logs the full
  reason (with Zitadel's own response, when there is one) at `:warning`.

    * `{:invalid_credentials, :user_not_found}` — no user matches the SASL name.
    * `{:invalid_credentials, :unknown_user_type}` — user is neither human nor machine.
    * `{:invalid_credentials, {status, body}}` — Zitadel refused the
      password/PAT; `body` is Zitadel's error (e.g. `"Errors.User.Password.Invalid"`).
    * `{:invalid_credentials, :no_session_token}` — session created without a token.
    * `:mfa_required`, `:user_mismatch`, `:email_not_verified`, `:scope_missing`.
    * `{:zitadel_failed, {status, body}}` / `{:zitadel_failed, exception}` —
      Zitadel errored or was unreachable.

  ## MFA

  The SMTP wire has no place to put a TOTP/WebAuthN response, and Zitadel's
  Session API checks only the factors it is given: a password check
  succeeds for a user with a second factor as well. A password-only SMTP
  login would thus bypass that user's second factor, so human users with a
  second factor (TOTP, U2F security key, OTP by SMS or email, recovery
  codes) are rejected
  with `:mfa_required`. Give such users a service account for mail (its PAT
  is the mail password), or set `:allow_mfa_users` to accept the password
  alone.

  A login policy that forces MFA is not checked: a user who has not set up
  a second factor yet still passes with the password.

  ## Example pipeline entry

      {FeatherAdapters.Auth.ZitadelIdP,
       issuer: "https://auth.example.com",
       project_id: "<PROJECT_ID>",
       service_pat: "/usr/local/etc/feather/zitadel.pat" |> File.read!() |> String.trim()}
  """

  use FeatherAdapters.Auth.Helpers
  @behaviour FeatherAdapters.Adapter

  require Logger

  @type state :: %{
          issuer: String.t(),
          service_pat: Feather.Secret.t(),
          project_id: String.t(),
          required_scope: String.t() | nil,
          require_email_verified: boolean(),
          allow_mfa_users: boolean(),
          session_lifetime: pos_integer(),
          req_options: keyword()
        }

  # Second factors in Zitadel's AuthenticationMethodType (user/v2), recovery
  # codes included, which stand in for one. A passkey is a first factor
  # (passwordless login), an identity provider link none.
  @second_factors [
    "AUTHENTICATION_METHOD_TYPE_TOTP",
    "AUTHENTICATION_METHOD_TYPE_U2F",
    "AUTHENTICATION_METHOD_TYPE_OTP_SMS",
    "AUTHENTICATION_METHOD_TYPE_OTP_EMAIL",
    "AUTHENTICATION_METHOD_TYPE_RECOVERY_CODE"
  ]

  @impl true
  def init_session(opts) do
    issuer = opts |> Keyword.fetch!(:issuer) |> String.trim_trailing("/")
    service_pat = opts |> Keyword.fetch!(:service_pat) |> Feather.Secret.wrap()
    project_id = Keyword.fetch!(opts, :project_id)
    required_scope = Keyword.get(opts, :required_scope, "mail.access")
    require_email_verified = Keyword.get(opts, :require_email_verified, true)

    %{
      issuer: issuer,
      service_pat: service_pat,
      project_id: project_id,
      required_scope: required_scope,
      require_email_verified: require_email_verified,
      allow_mfa_users: Keyword.get(opts, :allow_mfa_users, false),
      session_lifetime: Keyword.get(opts, :session_lifetime, 60),
      req_options: Keyword.get(opts, :req_options, [])
    }
  end

  @impl true
  def auth({sasl_user, credential}, meta, state) do
    with {:ok, user_id, user_type, user} <- resolve_user(sasl_user, state),
         :ok <- verify_credential(user_type, user_id, credential, state),
         :ok <- check_email_verified(user_type, user, state),
         :ok <- check_role(user_id, state) do
      # Use the Zitadel `username` as the authenticated identity rather than the
      # email. The username is admin-assigned and stable; a user's email may be
      # self-service editable, which — combined with localpart-based sender
      # validation — would otherwise let a user authorize themselves to send as
      # an arbitrary localpart by changing their own email. Falls back to the
      # email, then the raw SASL name, when no username is present.
      identity =
        get_in(user, ["user", "username"]) ||
          get_in(user, ["user", "human", "email", "email"]) ||
          sasl_user

      meta =
        meta
        |> Map.put(:user, identity)
        |> Map.put(:authenticated, true)
        |> Map.put(:zitadel_user_id, user_id)
        |> Map.put(:zitadel_user_type, user_type)

      {:ok, meta, state}
    else
      # Feather.Session logs the reason with the user and peer address.
      {:error, reason} -> {:halt, reason, state}
    end
  end

  @impl true
  def format_reason(reason) when is_atom(reason) or is_tuple(reason) do
    case reason do
      :invalid_credentials -> "535 5.7.8 Authentication failed"
      {:invalid_credentials, _detail} -> "535 5.7.8 Authentication failed"
      :mfa_required -> "535 5.7.8 Authentication failed (MFA enabled)"
      :scope_missing -> "535 5.7.8 Authentication failed"
      :email_not_verified -> "535 5.7.8 Authentication failed"
      :user_mismatch -> "535 5.7.8 Authentication failed"
      {:zitadel_failed, _} -> "454 4.7.0 Authentication temporarily unavailable"
      _ -> super(reason)
    end
  end

  def format_reason(reason), do: super(reason)

  # ============ HTTP ============

  defp request(state, method, path, opts) do
    [method: method, url: state.issuer <> path, retry: false]
    |> Keyword.merge(opts)
    |> Keyword.merge(state.req_options)
    |> Req.request()
  end

  defp service_request(state, method, path, opts \\ []) do
    request(state, method, path, [auth: bearer(state)] ++ opts)
  end

  # ============ User resolution ============

  defp resolve_user(sasl_user, state) do
    body = %{
      queries: [
        %{
          orQuery: %{
            queries: [
              %{emailQuery: %{emailAddress: sasl_user}},
              %{loginNameQuery: %{loginName: sasl_user}}
            ]
          }
        }
      ]
    }

    case service_request(state, :post, "/v2/users", json: body) do
      {:ok, %Req.Response{status: 200, body: %{"result" => [%{"userId" => uid} = u | _]}}} ->
        {:ok, uid, user_type(u), %{"user" => u}}

      {:ok, %Req.Response{status: 200}} ->
        {:error, {:invalid_credentials, :user_not_found}}

      {:ok, %Req.Response{status: s, body: b}} ->
        {:error, {:zitadel_failed, {s, b}}}

      {:error, reason} ->
        {:error, {:zitadel_failed, reason}}
    end
  end

  defp user_type(%{"human" => _}), do: :human
  defp user_type(%{"machine" => _}), do: :machine
  defp user_type(_), do: :unknown

  # ============ Credential verification ============

  defp verify_credential(:human, user_id, password, state) do
    body = %{
      checks: %{
        user: %{userId: user_id},
        password: %{password: password}
      },
      # A session without a lifetime never expires. It is deleted right
      # below; the lifetime only matters if that fails.
      lifetime: "#{state.session_lifetime}s"
    }

    case service_request(state, :post, "/v2/sessions", json: body) do
      {:ok, %Req.Response{status: 201, body: resp}} ->
        delete_session(resp, state)

        with :ok <- ensure_no_pending_factors(resp) do
          check_second_factors(user_id, state)
        end

      {:ok, %Req.Response{status: status, body: body}} when status in [400, 401, 403] ->
        {:error, {:invalid_credentials, {status, body}}}

      {:ok, %Req.Response{status: status, body: body}} ->
        {:error, {:zitadel_failed, {status, body}}}

      {:error, reason} ->
        {:error, {:zitadel_failed, reason}}
    end
  end

  defp verify_credential(:machine, user_id, pat, state) do
    case request(state, :get, "/oidc/v1/userinfo", auth: {:bearer, pat}) do
      {:ok, %Req.Response{status: 200, body: %{"sub" => ^user_id}}} ->
        :ok

      {:ok, %Req.Response{status: 200, body: %{"sub" => _other_sub}}} ->
        # PAT is valid but belongs to a different account than the SASL
        # username resolved to.
        {:error, :user_mismatch}

      {:ok, %Req.Response{status: status, body: body}} when status in [401, 403] ->
        {:error, {:invalid_credentials, {status, body}}}

      {:ok, %Req.Response{status: s, body: b}} ->
        {:error, {:zitadel_failed, {s, b}}}

      {:error, reason} ->
        {:error, {:zitadel_failed, reason}}
    end
  end

  defp verify_credential(:unknown, _, _, _),
    do: {:error, {:invalid_credentials, :unknown_user_type}}

  # The session served only to check the password. Its creator may delete
  # it; the session token is sent as well, which also suffices. A failure is
  # logged and does not change the result: the session expires after
  # :session_lifetime anyway.
  defp delete_session(%{"sessionId" => id} = resp, state) when is_binary(id) do
    body = %{sessionToken: resp["sessionToken"]}

    case service_request(state, :delete, "/v2/sessions/" <> URI.encode(id), json: body) do
      {:ok, %Req.Response{status: 200}} ->
        :ok

      {:ok, %Req.Response{status: status}} ->
        Logger.warning("[ZitadelIdP] could not delete session #{id}: HTTP #{status}")

      {:error, reason} ->
        Logger.warning("[ZitadelIdP] could not delete session #{id}: #{inspect(reason)}")
    end
  end

  defp delete_session(_resp, _state), do: :ok

  # Zitadel returns challenges only when the request asks for them, which
  # this one does not; kept for a session reply that carries them anyway.
  defp ensure_no_pending_factors(%{"sessionToken" => _, "challenges" => challenges})
       when challenges not in [nil, %{}] do
    {:error, :mfa_required}
  end

  defp ensure_no_pending_factors(%{"sessionToken" => token}) when is_binary(token), do: :ok
  defp ensure_no_pending_factors(_), do: {:error, {:invalid_credentials, :no_session_token}}

  defp check_second_factors(_user_id, %{allow_mfa_users: true}), do: :ok

  defp check_second_factors(user_id, state) do
    path = "/v2/users/" <> URI.encode(user_id) <> "/authentication_methods"

    case service_request(state, :get, path) do
      {:ok, %Req.Response{status: 200, body: body}} ->
        types = (is_map(body) && body["authMethodTypes"]) || []

        if Enum.any?(types, &(&1 in @second_factors)),
          do: {:error, :mfa_required},
          else: :ok

      {:ok, %Req.Response{status: s, body: b}} ->
        {:error, {:zitadel_failed, {s, b}}}

      {:error, reason} ->
        {:error, {:zitadel_failed, reason}}
    end
  end

  # ============ Role / authorization check ============

  defp check_role(_user_id, %{required_scope: nil}), do: :ok

  defp check_role(user_id, %{required_scope: required, project_id: pid} = state) do
    body = %{
      queries: [
        %{userIdQuery: %{userId: user_id}},
        %{projectIdQuery: %{projectId: pid}}
      ]
    }

    case service_request(state, :post, "/management/v1/users/grants/_search", json: body) do
      {:ok, %Req.Response{status: 200, body: %{"result" => grants}}} when is_list(grants) ->
        if Enum.any?(grants, fn g -> required in (g["roleKeys"] || []) end),
          do: :ok,
          else: {:error, :scope_missing}

      {:ok, %Req.Response{status: 200}} ->
        {:error, :scope_missing}

      {:ok, %Req.Response{status: s, body: b}} ->
        {:error, {:zitadel_failed, {s, b}}}

      {:error, reason} ->
        {:error, {:zitadel_failed, reason}}
    end
  end

  # ============ Email verification (humans only) ============

  defp check_email_verified(:machine, _, _), do: :ok
  defp check_email_verified(_, _, %{require_email_verified: false}), do: :ok

  defp check_email_verified(:human, user, _) do
    case get_in(user, ["user", "human", "email", "isVerified"]) do
      true -> :ok
      _ -> {:error, :email_not_verified}
    end
  end

  defp check_email_verified(:unknown, _, _),
    do: {:error, {:invalid_credentials, :unknown_user_type}}

  defp bearer(state), do: {:bearer, Feather.Secret.reveal(state.service_pat)}
end
