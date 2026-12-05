defmodule Bonfire.OpenID.Web.Oauth.AuthorizeController do
  @behaviour Boruta.Oauth.AuthorizeApplication

  use Bonfire.UI.Common.Web, :controller

  alias Boruta.Oauth.AuthorizeResponse
  alias Boruta.Oauth.Error
  alias Boruta.Oauth.ResourceOwner
  alias Bonfire.OpenID.Web.OauthView
  alias Bonfire.OpenID.Web.Consent
  alias Bonfire.OpenID.Web.OauthConsentLive

  def oauth_module,
    do: Application.get_env(:bonfire_open_id, :oauth_module, Boruta.Oauth)

  def authorize(%Plug.Conn{} = conn, params) do
    current_account = current_account_or_id(conn)
    current_user = current_user(conn)
    conn = store_user_return_to(conn)

    login_hint = params["login_hint"]

    cond do
      is_nil(current_user) and is_nil(current_account) ->
        authorize_response(conn, nil)

      not is_nil(current_user) and login_hint_matches?(current_user, login_hint) ->
        authorize_response(conn, current_user)

      true ->
        # no single profile resolved (account-level session, or a login_hint that
        # doesn't match the current user): try to find a matching profile in the
        # account, else show the consent screen with an embedded profile picker
        case find_matching_user(current_account, login_hint) do
          {:ok, matching_user} ->
            authorize_response(conn, matching_user)

          _ ->
            debug(
              login_hint,
              "no single profile resolved, redirecting to the profile picker"
            )

            redirect_to_pick_profile(conn)
        end
    end
  end

  defp login_hint_matches?(_current_user, nil), do: true
  defp login_hint_matches?(_current_user, ""), do: true

  defp login_hint_matches?(current_user, login_hint) when is_binary(login_hint) do
    String.downcase(Bonfire.Me.Characters.display_username(current_user, false, true, "") || "") ==
      normalize_login_hint(login_hint)
  end

  defp login_hint_matches?(_current_user, _), do: true

  # Try to find a user in the account whose username matches the login_hint
  defp find_matching_user(current_account, login_hint) when is_binary(login_hint) do
    with username when is_binary(username) <- normalize_login_hint(login_hint),
         account_id when not is_nil(account_id) <- Bonfire.Common.Enums.id(current_account) do
      Bonfire.Me.Users.by_user_and_account(username, account_id)
    end
  end

  defp find_matching_user(_, _), do: nil

  # Extract bare downcased username from a login_hint like "@Alice@host:port"
  defp normalize_login_hint("@" <> rest), do: normalize_login_hint(rest)

  defp normalize_login_hint(username) when is_binary(username) and username != "" do
    username |> String.split("@") |> List.first() |> String.downcase()
  end

  defp normalize_login_hint(_), do: nil

  @doc "Callback called by Bonfire.UI.Common.redirect_to_previous_go when redirect back to /oauth/authorize after login. This extracts the query string and calls authorize/2 directly instead of redirecting back to this controller."
  def from_query_string(conn, query) do
    query_params =
      query
      |> debug("from_query_string query")
      |> Plug.Conn.Query.decode()
      |> debug("from_query_string decoded")
      |> Bonfire.OpenID.Provider.normalize_response_type()
      |> Bonfire.OpenID.Provider.ClientApps.maybe_transform_client_id()
      |> debug("query_params from_query_string")

    authorize(%{conn | query_params: query_params, params: query_params}, query_params)
  end

  defp authorize_response(conn, %_{} = current_user) do
    with {:ok, %ResourceOwner{} = resource_owner} <- Bonfire.OpenID.get_user(current_user) do
      if Consent.consented?(
           current_user,
           conn.query_params["client_id"],
           conn.query_params["scope"]
         ) do
        # already consented to this client + scopes: issue the code/token directly
        conn
        |> oauth_module().authorize(
          resource_owner,
          __MODULE__
        )
      else
        # validate the request, then show the consent screen (via preauthorize_success)
        conn
        |> oauth_module().preauthorize(
          resource_owner,
          __MODULE__
        )
      end
    else
      e ->
        err(e, "Could not build resource owner from current_user")
    end
  end

  defp authorize_response(conn, _params) do
    redirect_to_login(conn)
  end

  @impl Boruta.Oauth.AuthorizeApplication
  def authorize_success(
        conn,
        %AuthorizeResponse{} = response
      ) do
    conn
    # |> Plug.Conn.put_status(303) # TODO? to support redirect after a POST
    |> redirect_to(
      AuthorizeResponse.redirect_to_url(response)
      |> debug("authorize_success redirect url"),
      type: :maybe_external
    )
  end

  @impl Boruta.Oauth.AuthorizeApplication
  def authorize_error(
        conn,
        %Error{status: :unauthorized, error: :invalid_client} = error
      ) do
    error(error, "Invalid client error")

    authorize_error(
      conn,
      %{error | status: :bad_request}
    )
  end

  def authorize_error(
        %Plug.Conn{} = conn,
        %Error{status: :unauthorized} = error
      ) do
    warn(error, "Redirecting to login for unauthorized error")
    redirect_to_login(conn)
  end

  def authorize_error(
        conn,
        %Error{format: format} = error
      )
      when not is_nil(format) do
    error(error, "Redirecting to error")

    conn
    |> redirect_to(
      Bonfire.OpenID.Web.ErrorRedirect.url(error),
      type: :maybe_external
    )
  end

  def authorize_error(
        conn,
        %Error{
          status: status,
          error: :invalid_client = error,
          error_description: error_description
        }
      ) do
    error(conn.query_params, inspect(error))

    conn
    |> put_status(status)
    |> put_view(OauthView)
    |> render("error.html", error: error, error_description: error_description)
  end

  def authorize_error(
        conn,
        %Error{status: status, error: error, error_description: error_description}
      ) do
    error(error, inspect(error_description))

    conn
    |> put_status(status)
    |> put_view(OauthView)
    |> render("error.html", error: error, error_description: error_description)
  end

  @impl Boruta.Oauth.AuthorizeApplication
  def preauthorize_success(conn, authorization) do
    # the request is valid: render the scope-consent screen
    OauthConsentLive.live_render_consent(conn, authorization, "/oauth/authorize")
  end

  @impl Boruta.Oauth.AuthorizeApplication
  def preauthorize_error(conn, error) do
    authorize_error(conn, error)
  end

  defp store_user_return_to(conn, url \\ nil) do
    # in its own short-lived cookie (`set_go_after/2`), so an abandoned authorization doesn't resume at a later sign-in
    conn
    |> set_go_after(url || current_path(conn, conn.query_params))
  end

  def redirect_to_pick_profile(conn, go_after_url \\ nil) do
    # where to redirect in order for the user to login
    # NOTE: after successfully logged in, it should redirect to `get_session(conn, :go)`
    redirect_to(
      conn,
      "#{Bonfire.Common.URIs.path(:switch_user)}?context=openid&#{URI.encode_query(%{"go" => go_after_url || current_path(conn, conn.query_params)})}"
    )
  end

  def redirect_to_login(conn, go_after_url \\ nil) do
    query =
      %{"go" => go_after_url || current_path(conn, conn.query_params)}

    login_hint =
      case conn.params do
        %Plug.Conn.Unfetched{} -> conn.query_params["login_hint"]
        params -> params["login_hint"]
      end

    query =
      case normalize_login_hint(login_hint) do
        nil -> query
        hint -> Map.put(query, "email_or_username", hint)
      end

    redirect_to(
      conn,
      "#{Bonfire.Common.URIs.path(:login)}?#{URI.encode_query(query)}"
    )
  end
end
