defmodule Bonfire.OpenID.Client.LinkProviderAliasTest do
  @moduledoc "SSO links keep the account's details but never the provider's tokens."
  use Bonfire.DataCase, async: false
  @moduletag :backend
  import Bonfire.Common.Config, only: [repo: 0]

  alias Bonfire.OpenID.Client
  alias Bonfire.Files.Media
  alias Bonfire.Common.Text

  @tokens %{
    "access_token" => "gho_secret",
    "refresh_token" => "ghr_secret",
    "id_token" => "eyJ.secret.jwt",
    "token_type" => "bearer",
    "expires_in" => 28800,
    "scope" => "read:user"
  }

  defp provider_metadata(url, provider) do
    {:ok, media} = Media.get_by_path(url)
    e(media.metadata, provider, nil)
  end

  test "a linked account keeps its profile details but not the service's tokens" do
    user = fake_user!()
    url = "https://github.com/octo-#{Text.random_string()}"

    assert {:ok, _} =
             Client.link_provider_alias(
               user,
               "github",
               [display_name: "GitHub"],
               Map.merge(@tokens, %{"html_url" => url, "login" => "octo"})
             )

    stored = provider_metadata(url, "github")

    assert stored["login"] == "octo"
    assert stored["html_url"] == url
    refute Enum.any?(Map.keys(@tokens), &Map.has_key?(stored, &1))
  end

  test "an ORCID link keeps the iD the profile shows" do
    user = fake_user!()
    orcid = "0000-0002-1825-#{Enum.random(1000..9999)}"

    assert {:ok, _} =
             Client.link_provider_alias(
               user,
               "orcid",
               [display_name: "ORCID"],
               Map.merge(@tokens, %{
                 "iss" => "https://orcid.org",
                 "sub" => orcid,
                 "orcid" => orcid,
                 "name" => "Josiah Carberry"
               })
             )

    stored = provider_metadata("https://orcid.org/#{orcid}", "orcid")

    assert stored["orcid"] == orcid
    refute Map.has_key?(stored, "access_token")
  end

  test "linking again replaces a link saved with tokens by one without" do
    user = fake_user!()
    url = "https://github.com/relinked-#{Text.random_string()}"

    # pre-fix link
    {:ok, _} =
      Bonfire.Social.Graph.Aliases.add(
        user,
        {:provider, "github", "GitHub", url, Map.merge(@tokens, %{"html_url" => url})},
        update_existing: true
      )

    assert provider_metadata(url, "github")["access_token"]

    {:ok, _} =
      Client.link_provider_alias(
        user,
        "github",
        [display_name: "GitHub"],
        Map.merge(@tokens, %{"html_url" => url, "login" => "relinked"})
      )

    stored = provider_metadata(url, "github")
    assert stored["login"] == "relinked"
    refute Map.has_key?(stored, "access_token")
  end

  test "scrubbing removes the tokens saved on existing links and leaves the rest" do
    user = fake_user!()
    url = "https://github.com/scrubbed-#{Text.random_string()}"

    # pre-fix link
    {:ok, _} =
      Bonfire.Social.Graph.Aliases.add(
        user,
        {:provider, "github", "GitHub", url,
         Map.merge(@tokens, %{"html_url" => url, "login" => "scrubbed"})},
        update_existing: true
      )

    # unrelated Media is left alone
    {:ok, preview} =
      Media.insert(
        user,
        "https://example.com/#{Text.random_string()}",
        %{
          media_type: "link",
          size: 0
        },
        %{metadata: %{"facebook" => %{"title" => "A page", "scope" => "kept"}}}
      )

    Client.scrub_stored_provider_tokens(repo())

    {:ok, media} = Media.get_by_path(url)
    stored = media.metadata["github"]

    assert stored["login"] == "scrubbed"
    refute Enum.any?(Map.keys(@tokens), &Map.has_key?(stored, &1))
    assert media.metadata["name"] == "GitHub"
    assert media.metadata["verified"] == true

    assert %{metadata: %{"facebook" => %{"scope" => "kept"}}} = repo().get(Media, preview.id)
  end

  describe "another user reading the link through the GraphQL API" do
    # `media` returns any Media's metadata to any logged-in user
    @media_query """
    query($id: ID) {
      media(filter: {id: $id}) {
        metadata
      }
    }
    """

    defp read_as(user, media_id) do
      {:ok, result} =
        Absinthe.run(@media_query, Bonfire.API.GraphQL.Schema,
          variables: %{"id" => media_id},
          context: Bonfire.API.GraphQL.Schema.context(%{current_user: user})
        )

      refute result[:errors]
      get_in(result, [:data, "media", "metadata"])
    end

    test "sees a link saved before the fix with its tokens, and without them once scrubbed" do
      linker = fake_user!()
      reader = fake_user!()
      url = "https://github.com/leaked-#{Text.random_string()}"

      # pre-fix link
      {:ok, _} =
        Bonfire.Social.Graph.Aliases.add(
          linker,
          {:provider, "github", "GitHub", url,
           Map.merge(@tokens, %{"html_url" => url, "login" => "leaked"})},
          update_existing: true
        )

      {:ok, media} = Media.get_by_path(url)

      # the bug
      assert inspect(read_as(reader, media.id)) =~ "gho_secret"

      Client.scrub_stored_provider_tokens(repo())

      seen = inspect(read_as(reader, media.id))
      assert seen =~ "leaked"
      refute seen =~ "gho_secret"
      refute seen =~ "ghr_secret"
      refute seen =~ "eyJ.secret.jwt"
    end

    test "never sees the tokens of a link made after the fix" do
      linker = fake_user!()
      reader = fake_user!()
      url = "https://github.com/linked-#{Text.random_string()}"

      {:ok, _} =
        Client.link_provider_alias(
          linker,
          "github",
          [display_name: "GitHub"],
          Map.merge(@tokens, %{"html_url" => url, "login" => "linked"})
        )

      {:ok, media} = Media.get_by_path(url)

      seen = inspect(read_as(reader, media.id))
      assert seen =~ "linked"
      refute seen =~ "gho_secret"
      refute seen =~ "ghr_secret"
      refute seen =~ "eyJ.secret.jwt"
    end
  end
end
