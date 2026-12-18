defmodule Bonfire.OpenID.Web.OIDCPKCETest do
  @moduledoc """
  An OpenID Connect sign-in sends PKCE (RFC 7636, S256) made for that sign-in: a challenge in the authorize URL, and the verifier it was made from with the code exchange. A code stolen on its way back to the browser is then useless without the verifier, which never left this server. A provider's config can turn it off with `pkce: false`.

  The `OpenIDConnect` calls are patched, so the test sees what would be sent to the provider.
  """
  use Bonfire.OpenID.ConnCase, async: false
  use Repatch.ExUnit

  @moduletag capture_log: true

  setup do
    test_pid = self()

    Repatch.patch(OpenIDConnect, :authorization_uri, fn _provider, _redirect_uri, params ->
      Process.put(:oidc_nonce, params["nonce"])
      send(test_pid, {:authorize_params, params})
      {:ok, "https://orcid.org/authorize?" <> URI.encode_query(params)}
    end)

    Repatch.patch(OpenIDConnect, :fetch_tokens, fn _provider, params ->
      send(test_pid, {:token_params, params})
      {:ok, %{"id_token" => "token", "access_token" => "access"}}
    end)

    Repatch.patch(OpenIDConnect, :verify, fn _provider, _token ->
      {:ok,
       %{
         "iss" => "https://orcid.org",
         "sub" => "0000-0002-1825-0097",
         "nonce" => Process.get(:oidc_nonce)
       }}
    end)

    :ok
  end

  defp put_provider(overrides) do
    Process.put([:bonfire_open_id, :openid_connect_providers],
      orcid:
        Map.merge(
          %{
            discovery_document_uri: "https://orcid.org/.well-known/openid-configuration",
            client_id: "id",
            client_secret: "secret",
            scope: "openid",
            display_name: "ORCID"
          },
          overrides
        )
    )
  end

  # starts a sign-in and comes back with a code; returns what the authorize URL and the code exchange carried
  defp sign_in do
    conn = get(conn(), "/openid/client/orcid")
    assert_received {:authorize_params, authorize_params}

    get(recycle(conn), "/openid/client/orcid?code=c&state=#{authorize_params["state"]}")
    assert_received {:token_params, token_params}

    {authorize_params, Map.new(token_params, fn {k, v} -> {to_string(k), v} end)}
  end

  defp s256(verifier), do: Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false)

  test "the verifier sent with the code matches the challenge in the authorize URL" do
    put_provider(%{})

    {authorize_params, token_params} = sign_in()

    assert authorize_params["code_challenge_method"] == "S256"
    assert is_binary(challenge = authorize_params["code_challenge"])
    assert is_binary(verifier = token_params["code_verifier"])
    assert s256(verifier) == challenge
  end

  test "each sign-in gets its own challenge" do
    put_provider(%{})

    {first, _} = sign_in()
    {second, _} = sign_in()

    assert is_binary(first["code_challenge"])
    assert first["code_challenge"] != second["code_challenge"]
  end

  test "a provider configured with `pkce: false` gets neither" do
    put_provider(%{pkce: false})

    {authorize_params, token_params} = sign_in()

    # control: the sign-in reached the code exchange
    assert token_params["code"] == "c"
    refute Map.has_key?(authorize_params, "code_challenge")
    refute Map.has_key?(token_params, "code_verifier")
  end
end
