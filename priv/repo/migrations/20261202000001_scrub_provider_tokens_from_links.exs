defmodule Bonfire.OpenID.Repo.Migrations.ScrubProviderTokensFromLinks do
  use Ecto.Migration

  # SSO links stored the provider's tokens in their metadata
  def up do
    Bonfire.OpenID.Client.scrub_stored_provider_tokens(repo())
  end

  def down, do: :ok
end
