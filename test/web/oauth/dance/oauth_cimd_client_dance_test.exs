defmodule Bonfire.OpenID.OAuthCIMDClientDanceTest do
  @moduledoc """
  This instance connects, as an OAuth client, to a server nobody configured: the second instance, with no client registered there. It finds the server's endpoints in its metadata, sends the user there with its client document URL as `client_id` and a PKCE challenge, and exchanges the code it gets back, with the private-address check on. This is the path live account migration (LOLA) takes with the old server.

  The server only accepts a client document served over `https://`, so this needs both instances tunnelled (`just test-federation-dance-tunneled`, which sets `TUNNELED=yes`); without it, it skips itself. The test takes the code from the redirect itself instead of following it to a callback route.
  """
  use Bonfire.OpenID.DanceCase, async: false
  import Bonfire.OpenID.OAuthDance

  @moduletag :test_instance

  alias Bonfire.Common.Config
  alias Bonfire.Common.URIs
  alias Bonfire.OpenID.Client

  @callback_path "/test/cimd/callback"

  setup do
    # the client document must list the redirect URI, or the server refuses it
    Config.put([:bonfire_open_id, :client_redirect_paths], [@callback_path])
    on_exit(fn -> Config.delete(:client_redirect_paths, :bonfire_open_id) end)
    :ok
  end

  # ExUnit's own `skip:`, which still applies under `--only test_instance`
  if System.get_env("TUNNELED") != "yes",
    do:
      @tag(skip: "needs both instances tunnelled over https: just test-federation-dance-tunneled")

  test "connects to a server with no registered client, as its client document with PKCE",
       context do
    server = URIs.base_url(Bonfire.Web.FakeRemoteEndpoint)
    redirect_uri = URIs.base_url() <> @callback_path

    # control: both instances are on https, else the server never treats our client_id as a client document
    assert String.starts_with?(server, "https://")
    assert String.starts_with?(Client.cimd_client_id(), "https://")

    assert {:ok, metadata} =
             apply_with_repo_sync(fn -> Client.authorization_server_metadata(server) end)

    {verifier, challenge} = Client.pkce_pair()
    state = Bonfire.Common.Text.random_string()

    auth_url =
      Client.authorize_url(
        %{
          authorize_uri: metadata["authorization_endpoint"],
          redirect_uri: redirect_uri,
          scope: "identity data:public"
        },
        state,
        challenge
      )

    login_response = perform_login_flow(create_req_client(server), auth_url, context)

    callback = List.first(login_response.headers["location"])
    assert String.starts_with?(callback, redirect_uri)
    assert %{"code" => code, "state" => ^state} = extract_query_params(callback)

    assert {:ok, %{"access_token" => access_token}} =
             apply_with_repo_sync(fn ->
               Client.exchange_code(metadata["token_endpoint"], code,
                 redirect_uri: redirect_uri,
                 code_verifier: verifier
               )
             end)

    verify_userinfo_endpoint(server, access_token)
  end
end
