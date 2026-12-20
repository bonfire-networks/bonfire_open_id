defmodule Bonfire.OpenID.Web.OrphanedTokenApiTest do
  @moduledoc "A Bearer token whose OAuth client has been deleted is invalid, not a crash."
  use Bonfire.OpenID.ConnCase, async: false

  import Ecto.Query

  alias Bonfire.Me.Fake
  alias Bonfire.OpenID.Provider.ClientApps
  alias Boruta.Ecto.AccessTokens, as: AccessTokensAdapter
  import Boruta.Ecto.OauthMapper, only: [to_oauth_schema: 1]

  @moduletag :masto_api

  test "a token whose client was deleted gets a 401" do
    user = Fake.fake_user!(Fake.fake_account!())

    {:ok, client} =
      ClientApps.new(%{
        id: Faker.UUID.v4(),
        name: "test-orphaned-token-app-#{Faker.UUID.v4()}",
        redirect_uris: ["http://localhost:4000/oauth/callback"]
      })

    {:ok, token} =
      AccessTokensAdapter.create(
        %{client: to_oauth_schema(client), sub: user.id, scope: "read write"},
        []
      )

    # remove the client row only, as a client deletion that leaves its tokens behind would
    {1, _} =
      Boruta.Config.repo().delete_all(from(c in Boruta.Ecto.Client, where: c.id == ^client.id))

    # the token was cached on creation, so drop it to read it from the database as after a cache expiry
    {:ok, _} = Boruta.Ecto.TokenStore.invalidate(token)

    Phoenix.ConnTest.build_conn()
    |> put_req_header("accept", "application/json")
    |> put_req_header("authorization", "Bearer #{token.value}")
    |> get("/api/v1/accounts/verify_credentials")
    |> json_response(401)
  end
end
