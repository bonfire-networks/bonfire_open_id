defmodule Bonfire.OpenID.Client.ExchangeCodeTest do
  @moduledoc """
  `Bonfire.OpenID.Client.exchange_code/3` exchanges an authorization code at any token endpoint it is given, as a public client (no secret) by default, and returns the token data without signing anyone in. Live account migration (LOLA) uses it with servers nobody configured, so the private-address check is on unless the caller turns it off.

  Requests go through the HTTP client's test adapter, which hands each request to this test instead of sending it. The private-address check runs before the adapter.
  """
  use Bonfire.DataCase, async: false
  @moduletag :backend

  alias Bonfire.OpenID.Client

  @token_uri "https://source.local/token"
  @redirect_uri "https://bonfire.local/lola/callback"

  setup do
    # source.local doesn't resolve, so the private-address check would refuse it
    Process.put(:ssrf_allow_hosts, ["source.local:443"])
    :ok
  end

  # answers every request with `answer` and tells the test what was sent
  defp mock_token_endpoint(answer) do
    test_pid = self()

    Tesla.Mock.mock(fn %{url: url, body: body} ->
      send(test_pid, {:called, url, body})
      answer
    end)
  end

  test "exchanges a code at a given token endpoint as a public client" do
    mock_token_endpoint(Tesla.Mock.json(%{"access_token" => "t", "token_type" => "bearer"}))

    assert {:ok, %{"access_token" => "t"}} =
             Client.exchange_code(@token_uri, "c", redirect_uri: @redirect_uri)

    assert_received {:called, @token_uri, body}
    sent = URI.decode_query(body)

    assert sent["grant_type"] == "authorization_code"
    assert sent["code"] == "c"
    assert sent["redirect_uri"] == @redirect_uri
    assert sent["client_id"] == Client.cimd_client_id()
    refute Map.has_key?(sent, "client_secret")
  end

  test "sends the secret and PKCE verifier when given" do
    mock_token_endpoint(Tesla.Mock.json(%{"access_token" => "t"}))

    assert {:ok, _} =
             Client.exchange_code(@token_uri, "c",
               redirect_uri: @redirect_uri,
               client_id: "id",
               client_secret: "secret",
               code_verifier: "verifier"
             )

    assert_received {:called, @token_uri, body}

    assert %{"client_id" => "id", "client_secret" => "secret", "code_verifier" => "verifier"} =
             URI.decode_query(body)
  end

  test "reads a form-encoded token answer" do
    mock_token_endpoint(%Tesla.Env{status: 200, body: "access_token=t&token_type=bearer"})

    assert {:ok, %{"access_token" => "t", "token_type" => "bearer"}} =
             Client.exchange_code(@token_uri, "c", redirect_uri: @redirect_uri)
  end

  test "returns the server's error answer" do
    mock_token_endpoint(
      Tesla.Mock.json(%{"error" => "invalid_grant", "error_description" => "used"}, status: 400)
    )

    assert {:error, %{"error" => "invalid_grant", "error_description" => "used"}} =
             Client.exchange_code(@token_uri, "c", redirect_uri: @redirect_uri)
  end

  test "refuses a token endpoint on a private address unless told not to check" do
    mock_token_endpoint(Tesla.Mock.json(%{"access_token" => "t"}))
    private = "http://127.0.0.1/token"

    assert {:error, {:ssrf, _}} = Client.exchange_code(private, "c", redirect_uri: @redirect_uri)
    refute_received {:called, _, _}

    # control: the same request, unchecked, does reach the endpoint
    assert {:ok, _} =
             Client.exchange_code(private, "c", redirect_uri: @redirect_uri, ssrf_check: false)

    assert_received {:called, ^private, _}
  end
end
