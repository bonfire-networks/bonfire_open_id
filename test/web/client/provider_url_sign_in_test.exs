defmodule Bonfire.OpenID.Web.ProviderUrlSignInTest do
  @moduledoc """
  A sign-in through a service that shares no email logs in the user who is verified for the service's profile URL: the one who linked that service, not someone who only added the same URL as a plain link on their profile.
  """
  use Bonfire.OpenID.ConnCase, async: false
  use Repatch.ExUnit

  @moduletag capture_log: true

  alias Bonfire.Social.Graph.Aliases
  alias Bonfire.Files.Media

  setup do
    Process.put([:bonfire_open_id, :oauth2_providers],
      github: [
        display_name: "GitHub",
        client_id: "id",
        client_secret: "secret",
        authorize_uri: "https://sso.example.local/authorize",
        access_token_uri: "https://sso.example.local/token",
        userinfo_uri: "https://sso.example.local/userinfo",
        scope: "profile",
        enable_signup: true
      ]
    )

    # unfurl's favicon lookup uses Req, which Tesla.Mock doesn't intercept
    Process.put(:req_adapter, fn request -> {request, Req.Response.new(status: 404)} end)

    {:ok, url: "https://github.com/alice-#{Bonfire.Common.Text.random_string()}"}
  end

  # the service answers with a profile that has no email, and the browser comes back
  defp come_back(url) do
    Tesla.Mock.mock_global(fn
      %{method: :post, url: "https://sso.example.local/token"} ->
        Tesla.Mock.json(%{"access_token" => "access"})

      %{method: :get, url: "https://sso.example.local/userinfo"} ->
        Tesla.Mock.json(%{"id" => "123", "html_url" => url})

      %{url: ^url} ->
        %Tesla.Env{
          status: 200,
          headers: [{"content-type", "text/html; charset=utf-8"}],
          body: "<html><head><title>A profile</title></head><body></body></html>"
        }

      _ ->
        %Tesla.Env{status: 404, body: ""}
    end)

    conn = get(conn(), "/openid/client/github")
    assert [location] = Plug.Conn.get_resp_header(conn, "location")

    state =
      location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query() |> Map.fetch!("state")

    get(recycle(conn), "/openid/client/github?code=c&state=#{state}")
  end

  defp signed_in_as?(conn, user), do: get_session(conn, :current_user_id) == user.id

  defp link(user, url) do
    assert {:ok, _} =
             Bonfire.OpenID.Client.link_provider_alias(
               user,
               :github,
               [display_name: "GitHub"],
               %{"html_url" => url, "login" => "alice"}
             )
  end

  # the plain link: same URL, added by hand
  defp plain_alias(user, url) do
    Tesla.Mock.mock_global(fn
      %{url: ^url} ->
        %Tesla.Env{
          status: 200,
          headers: [{"content-type", "text/html; charset=utf-8"}],
          body: "<html><head><title>A profile</title></head><body></body></html>"
        }

      _ ->
        %Tesla.Env{status: 404, body: ""}
    end)

    assert {:ok, _} = Aliases.add(user, url)
  end

  test "the user who linked the service is signed in", %{url: url} do
    alice = Bonfire.Me.Fake.fake_user!()
    link(alice, url)

    assert signed_in_as?(come_back(url), alice)
  end

  test "a user who only added the URL as a plain link is not signed in as, when nobody linked it",
       %{url: url} do
    alice = Bonfire.Me.Fake.fake_user!()
    mallory = Bonfire.Me.Fake.fake_user!()
    plain_alias(mallory, url)

    # control: the plain link is the same link media a sign-in looks up
    assert {:ok, media} = Media.get_by_path(url)
    assert media.media_type == "github"

    conn = come_back(url)

    refute signed_in_as?(conn, mallory)
    refute signed_in_as?(conn, alice)
  end

  test "the user who linked the service is still signed in when someone else added the same URL",
       %{
         url: url
       } do
    alice = Bonfire.Me.Fake.fake_user!()
    mallory = Bonfire.Me.Fake.fake_user!()
    link(alice, url)
    plain_alias(mallory, url)

    # control: both alias the link media
    assert length(Aliases.all_subjects_by_object(Media.get_by_path(url) |> elem(1))) == 2

    conn = come_back(url)

    assert signed_in_as?(conn, alice)
    refute signed_in_as?(conn, mallory)
  end

  test "a link made before the lists existed signs its creator in", %{url: url} do
    alice = Bonfire.Me.Fake.fake_user!()
    link(alice, url)
    {:ok, media} = Media.get_by_path(url)

    # as it was stored before: `true`, then the backfill
    import Ecto.Query
    repo = Bonfire.Common.Repo

    repo.update_all(from(m in "bonfire_files_media", where: m.id == type(^media.id, Needle.ULID)),
      set: [metadata: Map.put(media.metadata, "verified", true)]
    )

    rows =
      Bonfire.Social.Graph.VerifiedLinksMigration.base_query()
      |> where([m], m.id == type(^media.id, Needle.ULID))
      |> repo.all()

    assert [_] = rows
    Bonfire.Social.Graph.VerifiedLinksMigration.migrate(rows)

    assert {:ok, %{metadata: %{"verified" => [id]}}} = Media.get_by_path(url)
    assert id == alice.id

    assert signed_in_as?(come_back(url), alice)
  end
end
