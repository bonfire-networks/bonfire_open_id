defmodule Bonfire.OpenID.Web.OAuth2EndpointsFromConfigTest do
  @moduledoc """
  The token and userinfo endpoints an OAuth2 sign-in calls are the ones the admin configured for the provider, and nothing in the answer coming back to the browser can change them. This matters because those two calls skip the private-address check (a provider may be on the admin's own network), so an address chosen by someone else would be an open door.

  Requests go through the HTTP client's test adapter, which hands each URL to this test instead of sending it.
  """
  use Bonfire.OpenID.ConnCase, async: false

  @moduletag capture_log: true

  @provider "https://provider.local"
  @elsewhere "https://elsewhere.local"

  setup do
    test_pid = self()

    Tesla.Mock.mock_global(fn %{url: url, body: body} ->
      send(test_pid, {:called, url, body})
      Tesla.Mock.json(%{"access_token" => "t", "sub" => "1"})
    end)

    put_provider(:canary, client_secret: "secret")

    :ok
  end

  defp put_provider(name, overrides) do
    Process.put([:bonfire_open_id, :oauth2_providers], [
      {name,
       Keyword.merge(
         [
           display_name: "Canary",
           client_id: "id",
           authorize_uri: @provider <> "/authorize",
           access_token_uri: @provider <> "/token",
           userinfo_uri: @provider <> "/userinfo",
           enable_signup: false
         ],
         overrides
       )}
    ])
  end

  # what was sent since the last check, as `{url, body}`
  defp calls(acc \\ []) do
    receive do
      {:called, url, body} -> calls([{url, body} | acc])
    after
      200 -> Enum.reverse(acc)
    end
  end

  # starts the sign-in as a browser does and comes back with `extra` added to the answer
  defp sign_in(provider, extra \\ %{}) do
    conn = get(conn(), "/oauth/client/#{provider}")
    assert [location] = Plug.Conn.get_resp_header(conn, "location")
    %{"state" => state} = location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    query = URI.encode_query(Map.merge(%{"code" => "c", "state" => state}, extra))

    # what the sign-in ends in is not the point (the stand-in provider knows no people), only whom it called
    try do
      get(recycle(conn), "/oauth/client/#{provider}?" <> query)
    rescue
      Bonfire.Fail -> :ok
    end

    calls()
  end

  test "the sign-in calls the configured endpoints, and none named in the answer" do
    urls =
      sign_in(:canary, %{
        "access_token_uri" => @elsewhere <> "/token",
        "token_endpoint" => @elsewhere <> "/token",
        "userinfo_uri" => @elsewhere <> "/userinfo",
        "userinfo_endpoint" => @elsewhere <> "/userinfo"
      })
      |> Enum.map(&elem(&1, 0))

    # control: the configured token endpoint was called, so the flow got as far as it can
    assert (@provider <> "/token") in urls
    refute Enum.any?(urls, &String.starts_with?(&1, @elsewhere))
  end

  test "a provider the admin configured on a private address is still called" do
    put_provider(:canary, client_secret: "secret", access_token_uri: "http://127.0.0.1/token")

    urls = sign_in(:canary) |> Enum.map(&elem(&1, 0))

    assert "http://127.0.0.1/token" in urls
  end

  test "a provider configured with no secret gets the code, as a public client" do
    # no client_secret in its config
    put_provider(:canary, [])

    assert {_url, body} =
             sign_in(:canary) |> Enum.find(fn {url, _} -> url == @provider <> "/token" end)

    sent = URI.decode_query(body)
    assert sent["code"] == "c"
    refute Map.has_key?(sent, "client_secret")
  end
end
