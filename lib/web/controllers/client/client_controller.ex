defmodule Bonfire.OpenID.Web.ClientController do
  use Bonfire.UI.Common.Web, :controller

  # import Bonfire.OpenID
  alias Bonfire.OpenID.Client

  # The `Authentication` module here is an imaginary interface for setting session state
  def create(conn, %{"provider" => provider} = params) do
    params = Map.drop(params, ["provider"])

    with provider when not is_nil(provider) <- maybe_to_atom(provider) |> debug("provider") do
      if provider_config = ed(Client.open_id_connect_providers(), provider, nil) do
        #  redirect to authorization URL
        if params == %{} do
          # start flow: redirect to remote authorization URL
          state = Text.random_string()
          nonce = Text.random_string()

          case openid_provider_url(provider, provider_config, state, nonce) do
            {:ok, url} when is_binary(url) ->
              conn
              |> put_session(state_key(provider), state)
              # the id token must carry this back (checked in `with_open_id_connect/5`)
              |> put_session(nonce_key(provider), nonce)
              |> redirect_to(url, type: :maybe_external)

            other ->
              error(
                other,
                "OpenID redirect URL could not be generated for provider: #{Types.to_string_or_inspect(provider)}"
              )

              debug(provider_config, "provider")

              raise Bonfire.Fail, {:not_found, "Provider could not be reached"}
          end
        else
          # error or callback after coming back from remote 
          process_and_maybe_raise_error(
            conn,
            params,
            l("An error occurred when trying to sign in with OpenID"),
            false
          )

          with_verified_state(conn, provider, params, fn conn ->
            nonce = get_session(conn, nonce_key(provider))

            conn
            |> delete_session(nonce_key(provider))
            |> with_open_id_connect(provider, Map.new(provider_config), params, nonce)
          end)
        end
      else
        if provider_config = ed(Client.oauth2_providers(), provider, nil) do
          debug(provider_config)
          # start flow: redirect to remote authorization URL
          if params == %{} do
            state = Text.random_string()

            conn
            |> put_session(state_key(provider), state)
            |> redirect_to(oauth_provider_url(provider, provider_config, state),
              type: :maybe_external
            )
          else
            # error or callback after coming back from remote 
            process_and_maybe_raise_error(
              conn,
              params,
              l("An error occurred when trying to sign in with OAuth2"),
              false
            )

            with_verified_state(conn, provider, params, fn conn ->
              with_oauth2(conn, provider, Map.new(provider_config), params)
            end)
          end
        else
          raise Bonfire.Fail, {:not_found, "Provider #{Types.to_string_or_inspect(provider)}"}
        end
      end
    else
      other ->
        error(other, "Provider not found")

        raise Bonfire.Fail, {:not_found, "Provider #{Types.to_string_or_inspect(provider)}"}
    end
  end

  # One slot per provider in the browser's session, so a sign-in started with one service cannot be answered with another's state.
  defp state_key(provider), do: "client_state_#{provider}"

  # Same for the nonce an OpenID Connect sign-in sends: the id token that comes back must carry it, so a token issued for another sign-in is refused.
  defp nonce_key(provider), do: "client_nonce_#{provider}"

  # A sign-in service's answer is only accepted for a sign-in this browser started: its `state` must be the one sent when the browser was redirected there. It is used once, so a replayed answer is refused too. Without this, a link carrying someone else's code could sign a person in as that someone else.
  defp with_verified_state(conn, provider, params, fun) do
    key = state_key(provider)
    expected = get_session(conn, key)
    given = params["state"]
    conn = delete_session(conn, key)

    if is_binary(expected) and is_binary(given) and Plug.Crypto.secure_compare(expected, given) do
      fun.(conn)
    else
      refuse_sign_in(conn, provider, "its state did not match the one this browser sent")
    end
  end

  defp refuse_sign_in(conn, provider, why) do
    warn(provider, "Sign-in answer refused: #{why}")

    conn
    |> assign_flash(
      :error,
      l("That sign-in could not be completed. Please start again from the sign-in page.")
    )
    |> redirect_to("/login")
  end

  def oauth_provider_url(provider, config \\ nil, state \\ Bonfire.Common.Text.random_string()) do
    with config when not is_nil(config) <- config || ed(Client.oauth2_providers(), provider, nil) do
      params =
        %{
          # Required - indicates we want an authorization code
          "response_type" => config[:response_type] || "code",
          # Required - the client's ID (fall back to this instance's CIMD URL if not configured)
          "client_id" => config[:client_id] || Bonfire.OpenID.Client.cimd_client_id(),
          # "http://localhost:4001/openid_client/test_provider", # Required - must match registered URI
          "redirect_uri" => config[:redirect_uri],
          # Optional - space-separated list of requested permissions
          "scope" => config[:scope],
          # Recommended - random string to prevent CSRF
          "state" => state
          # "prompt" => "consent"            # Optional - force showing the consent screen
          # "code_challenge_method" => "S256" # Optional - PKCE hash method
          # "code_challenge" => ?, # Optional - for PKCE
        }
        |> URI.encode_query()

      "#{config[:authorize_uri]}?#{params}"
    else
      _ ->
        debug(
          Client.oauth2_providers(),
          "OAuth2 provider config not found for #{inspect(provider)}"
        )

        raise Bonfire.Fail, {:not_found, "OAuth2 provider not found"}
    end
  end

  def openid_callback_url(provider) do
    "#{Bonfire.Common.URIs.base_url()}/openid/client/#{provider}"
  end

  def openid_provider_url(
        provider,
        provider_config \\ nil,
        state \\ Bonfire.Common.Text.random_string(),
        nonce \\ Bonfire.Common.Text.random_string()
      ) do
    with provider_config when not is_nil(provider_config) <-
           provider_config || ed(Client.open_id_connect_providers(), provider, nil) do
      # Base parameters
      base_params = %{
        "state" => state,
        "nonce" => nonce
      }

      # Add PKCE parameters if present in config
      additional_params =
        case provider_config do
          %{pkce: true, code_challenge: code_challenge, code_challenge_method: method} ->
            Map.merge(base_params, %{
              "code_challenge" => code_challenge,
              "code_challenge_method" => method
            })

          _ ->
            base_params
        end

      provider_config
      |> OpenIDConnect.authorization_uri(openid_callback_url(provider), additional_params)
    else
      _ ->
        debug(
          Client.open_id_connect_providers(),
          "OpenID provider config not found for #{inspect(provider)}"
        )

        raise Bonfire.Fail, {:not_found, "OpenID provider not found"}
    end
  end

  defp user_info_body(userinfo_uri, access_token) do
    if userinfo_uri do
      # an endpoint of an identity provider the admin configured, which may be on a private address
      Bonfire.Common.HTTP.get(userinfo_uri, [{"authorization", "Bearer #{access_token}"}],
        ssrf_check: false
      )
    else
      {:ok, %{body: "{}"}}
    end
  end

  defp with_oauth2(
         conn,
         provider,
         %{
           client_id: client_id,
           access_token_uri: access_token_uri,
           client_secret: client_secret,
           redirect_uri: redirect_uri
         } = config,
         %{"code" => code} = _params
       ) do
    debug(code, "Received OAuth code at #{DateTime.utc_now()}")

    query =
      URI.encode_query(%{
        grant_type: config[:grant_type] || "authorization_code",
        code: code,
        client_id: client_id,
        client_secret: client_secret,
        redirect_uri: redirect_uri,
        scope: config[:scope]
      })

    with {:ok, %{body: token_result}} <-
           Bonfire.Common.HTTP.post(
             access_token_uri,
             query,
             [
               {"content-type", "application/x-www-form-urlencoded"},
               {"accept", "application/json"}
             ],
             # an endpoint of an identity provider the admin configured, which may be on a private address
             ssrf_check: false
           )
           |> debug("token_result"),
         #  Bonfire.Common.HTTP.post("#{access_token_uri}?#{query}", ""),
         %{"access_token" => access_token} = token_data <-
           (case Jason.decode(token_result) do
              {:ok, data} -> data
              _ -> URI.decode_query(token_result)
            end)
           |> debug("token_data"),
         {:ok, %{body: userinfo_body}} <- user_info_body(config[:userinfo_uri], access_token),
         {:ok, userinfo} <- Jason.decode(userinfo_body) do
      process_external_auth(
        conn,
        provider,
        config,
        userinfo |> only_trusted_email(provider) |> Enum.into(token_data)
      )
    else
      %{"error_description" => msg} = e ->
        error(e)
        raise Bonfire.Fail, {:unknown, msg}

      %{"error" => msg} = e when is_binary(msg) ->
        error(e)
        raise Bonfire.Fail, {:unknown, msg}

      e ->
        error(e)
        raise Bonfire.Fail, {:unknown, l("There was an error.")}
    end
  end

  defp with_oauth2(
         conn,
         _provider,
         %{client_id: client_id, authorize_uri: authorize_uri, redirect_uri: redirect_uri},
         _params
       ) do
    query =
      URI.encode_query(%{
        client_id: client_id,
        state: Text.random_string(),
        redirect_uri: redirect_uri
      })

    redirect_to(conn, debug("#{authorize_uri}?#{query}"), type: :maybe_external)
  end

  defp with_open_id_connect(conn, provider, provider_config, params, nonce) do
    info(params, "uri_params")

    # provider_config = provider_config
    # |> Map.put(:redirect_uri, "#{Bonfire.Common.URIs.base_url()}/openid/client/#{provider}")

    # Map.merge(params, %{"scope"=> "openid /read-public"})
    # each step is tagged so a failure names which one it was, rather than one message for both
    with {:exchange, {:ok, tokens}} <-
           {:exchange,
            OpenIDConnect.fetch_tokens(
              provider_config,
              Enums.input_to_atoms(params)
              |> Map.put(:redirect_uri, openid_callback_url(provider))
              |> info("prepared_params")
            )
            |> info("fetched_tokens")},
         {:verify, {:ok, claims}} <-
           {:verify,
            OpenIDConnect.verify(provider_config, tokens["id_token"]) |> info("verified_claims")},
         {:nonce, true} <- {:nonce, nonce_matches?(claims["nonce"], nonce)} do
      process_external_auth(
        conn,
        provider,
        provider_config,
        claims |> only_verified_email() |> Enum.into(tokens)
      )
    else
      {:nonce, _} ->
        refuse_sign_in(conn, provider, "its id token did not carry the nonce this browser sent")

      {:exchange, error} ->
        exchange_error(conn, error)

      {:verify, error} ->
        process_body_error(
          conn,
          error,
          l("The identity returned by the sign-in service could not be verified.")
        )
    end
  end

  defp nonce_matches?(given, expected) when is_binary(given) and is_binary(expected),
    do: Plug.Crypto.secure_compare(given, expected)

  defp nonce_matches?(_, _), do: false

  # An email the service has not verified (`email_verified: true`) must not reach an existing local account, or anyone who can set an arbitrary email at the service could sign in as its owner. It is then treated like an email the service did not share at all. An email with no account yet is kept, to sign the person up.
  defp only_verified_email(%{"email" => email} = claims) when is_binary(email) do
    if claims["email_verified"] in [true, "true"] or
         is_nil(Bonfire.Me.Accounts.get_by_email(email)),
       do: claims,
       else: Map.delete(claims, "email")
  end

  defp only_verified_email(claims), do: claims

  # OAuth2 services have no `email_verified` claim, so an email only reaches an existing local account when the admin listed the provider as trusted (`:trusted_oauth2_email_providers`, set by `OAUTH2_TRUSTED_EMAIL_PROVIDERS`). Otherwise it is treated like an email the service did not share at all; an email with no account yet is kept, to sign the person up.
  defp only_trusted_email(%{"email" => email} = userinfo, provider) when is_binary(email) do
    if to_string(provider) in Client.trusted_oauth2_email_providers() or
         is_nil(Bonfire.Me.Accounts.get_by_email(email)),
       do: userinfo,
       else: Map.delete(userinfo, "email")
  end

  defp only_trusted_email(userinfo, _provider), do: userinfo

  defp process_body_error(conn, body, error_msg) when is_binary(body) do
    case Jason.decode(body) do
      {:ok, body} ->
        process_and_maybe_raise_error(conn, body, error_msg)

      _ ->
        # not JSON, so there is no `error_description` to look for
        raise_error(conn, body, error_msg)
    end
  end

  # back through the clauses above, so a JSON body wrapped in a tuple still gets decoded and its `error_description` surfaced
  defp process_body_error(conn, {_, body}, error_msg) do
    process_body_error(conn, body, error_msg)
  end

  defp process_body_error(conn, body, error_msg) do
    process_and_maybe_raise_error(conn, body, error_msg)
  end

  defp exchange_error(conn, error) do
    case error_body(error) do
      %{"error" => "invalid_grant"} = body -> refused_code(conn, body)
      body -> process_body_error(conn, body, l("Could not complete sign-in with that service."))
    end
  end

  # The provider's response, decoded where it is JSON: `{:error, {status, body}}` is what `OpenIDConnect.fetch_tokens/2` returns on a non-2xx, and `{:error, :fetch_tokens, %{body: body}}` the shape of older versions.
  defp error_body({:error, {_status, body}}), do: error_body(body)
  defp error_body({:error, :fetch_tokens, %{body: body}}), do: error_body(body)

  defp error_body(body) when is_binary(body) do
    case Jason.decode(body) do
      {:ok, decoded} -> decoded
      _ -> body
    end
  end

  defp error_body(other), do: other

  # The provider refused the code, usually because it was already exchanged: a reload, a back-then-forward or a prefetch replays the callback, and codes are single-use. Not a server fault, so no error page, which would also replay the callback on refresh. A misconfigured redirect URI gets the same refusal, hence the log.
  defp refused_code(conn, body) do
    warn(body, "The sign-in service refused the authorization code")

    if current_user(conn) do
      # already signed in, so an earlier visit with this code worked
      redirect_to(conn, "/")
    else
      conn
      |> assign_flash(:error, l("That sign-in could not be completed. Please sign in again."))
      |> redirect_to("/login")
    end
  end

  defp process_and_maybe_raise_error(conn, data_or_params, error_msg, force? \\ true)

  defp process_and_maybe_raise_error(conn, %{} = data_or_params, error_msg, force?) do
    case data_or_params do
      %{"error_description" => e} = data_or_params ->
        raise_error(conn, data_or_params, e || error_msg)

      %{"error" => e} ->
        raise_error(conn, data_or_params, e || error_msg)

      _ ->
        if force?, do: raise_error(conn, data_or_params, error_msg), else: false
    end
  end

  defp process_and_maybe_raise_error(conn, data_or_params, error_msg, force?) do
    if force?, do: raise_error(conn, data_or_params, error_msg), else: false
  end

  defp raise_error(_conn, body, error_msg) do
    error(body, error_msg)

    raise Bonfire.Fail, {:unknown, error_msg}
  end

  defp process_external_auth(conn, provider, provider_config, params) do
    # debug(conn)

    if current_user = current_user(conn) do
      info(params, "params")

      with {:ok, _obj} <-
             Client.link_provider_alias(current_user, provider, provider_config, params) do
        redirect_to(conn, "/user")
      else
        e ->
          msg = l("An error occurred saving the external authentication.")
          error(e, msg)
          raise Bonfire.Fail, {:unknown, msg}
      end
    else
      email = params["email"]

      with true <- is_binary(email),
           # TODO: should check that this user has previously authenticated with this provider?
           {:ok, conn} <-
             maybe_apply(Bonfire.UI.Me.LoginController, :attempt, [conn, %{openid_email: email}],
               fallback_return: {:error, :not_found}
             ) do
        conn
      else
        false ->
          with [%{account: _} = user] <-
                 Client.user_external_url(params, provider_config)
                 ~> verified_subjects_for_provider_url(provider) do
            user = repo().maybe_preload(user, :account)
            info(user, "found user")

            if login_controller = maybe_module(Bonfire.UI.Me.LoginController),
              do: login_controller.logged_in(user.account, user, conn),
              else: handle_unknown_account_with_no_email(conn, provider, params)
          else
            [] ->
              handle_unknown_account_with_no_email(conn, provider, params)

            {:error, :not_found} ->
              handle_unknown_account_with_no_email(conn, provider, params)

            {:error, e} when is_binary(e) ->
              error(
                e,
                "cannot register new account with no email, and error occurred while trying to find existing account"
              )

              raise Bonfire.Fail, {:invalid_credentials, e}

            e ->
              error(
                e,
                "cannot register new account with no email, and error occurred while trying to find existing account"
              )

              raise Bonfire.Fail, :invalid_credentials
          end

        other ->
          info(other, "Could not login, attempt creating an account")

          # TODO: make this configurable per-provider
          with {:ok, conn} <-
                 maybe_apply(
                   Bonfire.UI.Me.SignupController,
                   :attempt,
                   [
                     conn,
                     %{openid_email: email},
                     %{},
                     [
                       must_confirm?: false,
                       # so the signup rules can tell which sign-in service this came from (e.g. a trusted one)
                       open_id_provider: {provider, nil}
                     ]
                   ],
                   fallback_return: {:error, :not_found}
                 )
                 |> info("attempted creating an account") do
            conn
          else
            other -> signup_refused(conn, other)
          end
      end
    end

    # rescue
    #   exception ->
    #     error(exception, "Exception during SSO attempt")

    #     send_resp(
    #       conn,
    #       401,
    #       l(
    #         "An unexpected error occurred while trying to find or create an account for you, please contact the instance admins."
    #       )
    #     )
  end

  @doc false
  # A sign-in through an external service that ends without a local account because one can't be created. Back to the login page with the instance's signup policy (public), never saying whether an account exists for this email; rather than an error page, which also replays the callback on refresh.
  def signup_refused(conn, error) do
    error(error, "Could not create an account from an SSO sign-in")

    conn
    |> assign_flash(:error, signup_refused_message(error))
    |> redirect_to("/login")
  end

  defp signup_refused_message({:error, inner}), do: signup_refused_message(inner)

  defp signup_refused_message(%Ecto.Changeset{errors: errors}),
    do: signup_refused_message(errors[:form])

  defp signup_refused_message({"invite_only", _}),
    do: l("New accounts on this instance need an invite. Ask an admin for one.")

  defp signup_refused_message({"signup_not_allowed", _}),
    do:
      l(
        "New accounts on this instance are limited to certain email domains or sign-in services. If yours isn't eligible, ask an admin for an invite."
      )

  defp signup_refused_message(_),
    do:
      l(
        "We couldn't sign you in with that service. Please try again, or contact the instance admins."
      )

  # only users the provider's link is verified for count, not others who added the same URL as a plain link
  defp verified_subjects_for_provider_url(url, provider) do
    files_media = maybe_module(Bonfire.Files.Media)
    aliases = maybe_module(Bonfire.Social.Graph.Aliases)

    with true <- !!(files_media && aliases),
         {:ok, %{metadata: metadata} = media} <-
           files_media.one([path: url, media_type: to_string(provider)],
             skip_boundary_check: true
           )
           |> ok_unwrap_media() do
      aliases.all_subjects_by_object(media, skip_boundary_check: true)
      |> Enum.filter(&(&1 && aliases.verified_for?(metadata, &1)))
    else
      _ -> []
    end
  end

  defp ok_unwrap_media({:ok, %{} = media}), do: {:ok, media}
  defp ok_unwrap_media(%{} = media), do: {:ok, media}
  defp ok_unwrap_media(_), do: :error

  defp handle_unknown_account_with_no_email(conn, provider, params) do
    debug(params, "no existing account found, and no email provided")

    # WIP: support sign up with openid/oauth providers who don't provide the user's email address, we need to have a form to request for an email address (and maybe optionally a PW too) so we can create an account for them and then link it to the provider token (we can skip email confirmation)

    cache_key = token_put_cache(provider, params)

    conn =
      conn
      |> assign(
        :open_id_provider,
        {provider, cache_key}
      )
      |> Plug.Conn.put_session(:open_id_provider, {provider, cache_key})

    if signup_controller = maybe_module(Bonfire.UI.Me.SignupController),
      do: signup_controller.render_view(conn),
      else: signup_refused(conn, {:error, :not_found})

    # raise Bonfire.Fail,
    #       {:invalid_credentials,
    #        l(
    #          "The SSO provider did not indicate an email for your account, which is not currently supported unless you first sign in to your Bonfire account and then add it in your profile settings."
    #        )}
  end

  @token_ttl to_timeout(minute: 30)

  def token_put_cache(provider, data) do
    key = "openid_provider:#{provider}:#{Bonfire.Common.Text.random_string()}"
    Bonfire.Common.Cache.put(key, data, expire: @token_ttl)

    key
  end
end
