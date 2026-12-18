defmodule Bonfire.OpenID.Client.AuthorizationServerMetadataTest do
  @moduledoc """
  To connect to a server nobody configured (e.g. the old server of someone moving here), the client reads where its endpoints are from its RFC 8414 metadata, and builds the authorize URL with `Bonfire.OpenID.Client.authorize_url/3`, as itself (its client document URL as `client_id`) unless told otherwise.

  The server's address comes from a user, so the private-address check stays on. Requests go through the HTTP client's test adapter, which hands each one to this test instead of sending it.
  """
  use Bonfire.DataCase, async: false
  @moduletag :backend

  alias Bonfire.OpenID.Client

  @server "https://source.local"
  @metadata_url @server <> "/.well-known/oauth-authorization-server"

  setup do
    # source.local doesn't resolve, so the private-address check would refuse it
    Process.put(:ssrf_allow_hosts, ["source.local:443"])
    :ok
  end

  defp metadata(overrides \\ %{}) do
    Map.merge(
      %{
        "issuer" => @server,
        "authorization_endpoint" => @server <> "/oauth/authorize",
        "token_endpoint" => @server <> "/oauth/token",
        "code_challenge_methods_supported" => ["S256"]
      },
      overrides
    )
  end

  defp mock_metadata(answer) do
    test_pid = self()

    Tesla.Mock.mock(fn %{url: url} ->
      send(test_pid, {:called, url})
      answer
    end)
  end

  describe "authorization_server_metadata/1" do
    test "reads a server's endpoints from its metadata" do
      mock_metadata(Tesla.Mock.json(metadata()))

      assert {:ok,
              %{
                "authorization_endpoint" => "https://source.local/oauth/authorize",
                "token_endpoint" => "https://source.local/oauth/token"
              }} = Client.authorization_server_metadata(@server)

      assert_received {:called, @metadata_url}
    end

    test "finds the metadata from any URL on the server" do
      mock_metadata(Tesla.Mock.json(metadata()))

      assert {:ok, _} = Client.authorization_server_metadata(@server <> "/users/alice")
      assert_received {:called, @metadata_url}
    end

    test "refuses metadata that names another issuer" do
      mock_metadata(Tesla.Mock.json(metadata(%{"issuer" => "https://elsewhere.local"})))

      assert {:error, _} = Client.authorization_server_metadata(@server)
    end

    test "refuses metadata missing an endpoint" do
      for missing <- ["authorization_endpoint", "token_endpoint"] do
        mock_metadata(Tesla.Mock.json(Map.delete(metadata(), missing)))

        assert {:error, _} = Client.authorization_server_metadata(@server),
               "should refuse metadata with no #{missing}"
      end
    end

    test "refuses a server on a private address without calling it" do
      mock_metadata(Tesla.Mock.json(metadata(%{"issuer" => "http://127.0.0.1"})))

      assert {:error, _} = Client.authorization_server_metadata("http://127.0.0.1")
      refute_received {:called, _}
    end
  end

  describe "authorize_url/3" do
    @config %{
      authorize_uri: @server <> "/oauth/authorize",
      redirect_uri: "https://bonfire.local/callback",
      scope: "activitypub_account_portability"
    }

    defp query(url), do: url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    test "asks for a code as this instance's client document, with the state" do
      url = Client.authorize_url(@config, "s")

      assert String.starts_with?(url, @server <> "/oauth/authorize?")

      assert %{
               "response_type" => "code",
               "client_id" => client_id,
               "redirect_uri" => "https://bonfire.local/callback",
               "scope" => "activitypub_account_portability",
               "state" => "s"
             } = query(url)

      assert client_id == Client.cimd_client_id()
      refute Map.has_key?(query(url), "code_challenge")
    end

    test "uses a configured client_id" do
      assert %{"client_id" => "id"} =
               query(Client.authorize_url(Map.put(@config, :client_id, "id"), "s"))
    end

    test "asks for PKCE with S256 when given a challenge" do
      assert %{"code_challenge" => "c", "code_challenge_method" => "S256"} =
               query(Client.authorize_url(@config, "s", "c"))
    end
  end
end
