defmodule Bonfire.OpenID.Web.SignInWithExternalProvidersLive do
  use Bonfire.UI.Common.Web, :stateless_component

  prop label, :string, default: nil
  prop source, :atom, default: nil
  prop include_providers, :list, default: nil

  defp provider_name(provider, config), do: to_string(config[:display_name] || provider)

  def filter_providers(providers, nil), do: providers
  def filter_providers(providers, []), do: providers

  def filter_providers(providers, include_providers) when is_list(include_providers) do
    Enum.filter(providers, fn {provider, _} -> provider in include_providers end)
  end
end
