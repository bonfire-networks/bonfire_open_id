defmodule Bonfire.OpenID.Web.OAuth2PKCETest do
  @moduledoc """
  An OAuth2 sign-in sends PKCE (RFC 7636, S256): a challenge in the authorize URL, and the verifier it was made from with the code exchange. A code stolen on its way back to the browser is then useless without the verifier, which never left this server. A provider's config can turn it off with `pkce: false`.

  Requests go through the HTTP client's test adapter, which hands each request to this test instead of sending it.
  """
  use Bonfire.OpenID.ConnCase, async: false

  @moduletag capture_log: true

  @provider "https://provider.local"

  setup do
    test_pid = self()

    Tesla.Mock.mock_global(fn %{url: url, body: body} ->
      send(test_pid, {:called, url, body})
      Tesla.Mock.json(%{"access_token" => "t", "sub" => "1"})
    end)

    :ok
  end

  defp put_provider(overrides) do
    Process.put([:bonfire_open_id, :oauth2_providers],
      forge:
        Keyword.merge(
          [
            client_id: "id",
            authorize_uri: @provider <> "/authorize",
            access_token_uri: @provider <> "/token",
            userinfo_uri: @provider <> "/userinfo",
            enable_signup: false
          ],
          overrides
        )
    )
  end

  # starts the sign-in, comes back with a code, and returns the authorize URL's query and what was sent to the token endpoint
  defp sign_in do
    conn = get(conn(), "/oauth/client/forge")
    assert [location] = Plug.Conn.get_resp_header(conn, "location")
    authorize_query = location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    try do
      get(recycle(conn), "/oauth/client/forge?code=c&state=#{authorize_query["state"]}")
    rescue
      Bonfire.Fail -> :ok
    end

    assert_received {:called, "https://provider.local/token", token_body}
    {authorize_query, URI.decode_query(token_body)}
  end

  test "the verifier sent with the code matches the challenge in the authorize URL" do
    put_provider([])

    {authorize_query, token_params} = sign_in()

    assert authorize_query["code_challenge_method"] == "S256"
    assert is_binary(challenge = authorize_query["code_challenge"])
    assert is_binary(verifier = token_params["code_verifier"])

    assert Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false) == challenge
  end

  test "a provider configured with `pkce: false` gets neither" do
    put_provider(pkce: false)

    {authorize_query, token_params} = sign_in()

    # control: the sign-in reached the token endpoint
    assert token_params["code"] == "c"
    refute Map.has_key?(authorize_query, "code_challenge")
    refute Map.has_key?(authorize_query, "code_challenge_method")
    refute Map.has_key?(token_params, "code_verifier")
  end
end
