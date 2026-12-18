defmodule Bonfire.OpenID.Client do
  import Untangle
  use Arrows
  use Bonfire.Common.Config
  use Bonfire.Common.Localise
  use Bonfire.Common.E
  alias Bonfire.Common.Utils
  alias Bonfire.Common.Types

  @doc """
  The CIMD client_id URL for this Bonfire instance.
  Used as `client_id` when this instance acts as an OAuth client to other servers.
  """
  def cimd_client_id do
    "#{Bonfire.Common.URIs.base_url()}/.well-known/oauth-client"
  end

  @doc """
  Where a provider's OpenID Connect discovery document lives, given its issuer. OpenID Connect Discovery 1.0 defines this as the issuer plus `/.well-known/openid-configuration`, so an issuer is all a provider has to publish. Returns nil for a blank issuer, so a caller can `||` it with an explicitly configured URL.

      iex> Bonfire.OpenID.Client.discovery_document_uri("https://provider.example")
      "https://provider.example/.well-known/openid-configuration"
  """
  def discovery_document_uri(issuer) when is_binary(issuer) and issuer != "" do
    String.trim_trailing(issuer, "/") <> "/.well-known/openid-configuration"
  end

  def discovery_document_uri(_), do: nil

  @doc """
  All redirect URIs this instance may use as an OAuth client: one per configured sign-in provider, then each path in `config :bonfire_open_id, :client_redirect_paths` (e.g. the live account migration callback), prefixed with this instance's base URL.

  The paths must be on this instance (relative, starting with `/`). A server that checks redirect URIs against the client document refuses any route not listed here.
  """
  def all_redirect_uris do
    base_url = Bonfire.Common.URIs.base_url()

    providers =
      for type <- [:openid, :oauth],
          {provider, _config} <-
            if(type == :openid, do: open_id_connect_providers(), else: oauth2_providers()) do
        provider_url(provider, type)
      end

    paths =
      for path <- Config.get([:bonfire_open_id, :client_redirect_paths], []) |> List.wrap(),
          do: base_url <> path

    Enum.uniq(providers ++ paths)
  end

  @doc """
  Reads a server's OAuth metadata (RFC 8414) from `/.well-known/oauth-authorization-server` on the origin of `server_url` (any URL on the server, e.g. an actor's), and returns it as `{:ok, map}`, with at least `authorization_endpoint` and `token_endpoint`.

  The server's address usually comes from a user, so the private-address check is on: a server on a private address is refused with `{:error, {:ssrf, reason}}` and never called. Metadata whose `issuer` is not that origin is refused (RFC 8414 §3.3), as is metadata missing either endpoint.

  It reads only that document: not OpenID Connect discovery (`/.well-known/openid-configuration`, see `discovery_document_uri/1`), not endpoints an ActivityPub actor declares, and not an issuer with a path (whose metadata RFC 8414 puts at `/.well-known/oauth-authorization-server/<path>`).
  """
  def authorization_server_metadata(server_url) do
    origin = Bonfire.Common.URIs.base_url(server_url)

    with {:ok, %{status: 200, body: body}} <-
           Bonfire.Common.HTTP.get(
             origin <> "/.well-known/oauth-authorization-server",
             [{"accept", "application/json"}]
           ),
         {:ok, %{} = metadata} <- if(is_binary(body), do: Jason.decode(body), else: {:ok, body}),
         true <- same_url?(metadata["issuer"], origin) || {:error, :issuer_mismatch},
         true <-
           (is_binary(metadata["authorization_endpoint"]) and
              is_binary(metadata["token_endpoint"])) || {:error, :missing_endpoint} do
      {:ok, metadata}
    else
      {:ok, %{status: status}} -> {:error, {:http_status, status}}
      {:error, _} = e -> e
      other -> {:error, other}
    end
  end

  defp same_url?(a, b) when is_binary(a) and is_binary(b),
    do: String.trim_trailing(a, "/") == String.trim_trailing(b, "/")

  defp same_url?(_, _), do: false

  @doc """
  The authorize URL to send a user to (RFC 6749 §4.1.1), from a config map: `authorize_uri`, `redirect_uri`, `scope`, `response_type` (default `"code"`) and `client_id` (default this instance's client document URL, `cimd_client_id/0`), with the `state` given. With a `code_challenge` (from `pkce_pair/0`) it asks for PKCE with S256, and the caller keeps the verifier for `exchange_code/3`.

  It doesn't check that the server supports what it asks for (a client document URL as `client_id`, PKCE): read that from `authorization_server_metadata/1` when it matters.
  """
  def authorize_url(config, state, code_challenge \\ nil) do
    pkce_params =
      if code_challenge,
        do: %{"code_challenge" => code_challenge, "code_challenge_method" => "S256"},
        else: %{}

    params =
      %{
        "response_type" => config[:response_type] || "code",
        "client_id" => config[:client_id] || cimd_client_id(),
        "redirect_uri" => config[:redirect_uri],
        "scope" => config[:scope],
        "state" => state
      }
      |> Map.merge(pkce_params)
      |> URI.encode_query()

    "#{config[:authorize_uri]}?#{params}"
  end

  @doc """
  Exchanges an authorization code for tokens at `token_uri` (RFC 6749 §4.1.3) and returns the token data, e.g. `{:ok, %{"access_token" => ...}}`. It signs nobody in: the caller does what it needs with the token.

  Options:
  - `redirect_uri:` the redirect URI the authorize request used. Most servers require it.
  - `client_id:` defaults to this instance's client document URL (`cimd_client_id/0`), as a public client. A server that doesn't accept client document URLs needs a `client_id` it issued.
  - `client_secret:` sent in the request body when given. HTTP Basic authentication (`client_secret_basic`) is not supported, so a server that requires it refuses the exchange.
  - `code_verifier:` the PKCE verifier (RFC 7636) from `pkce_pair/0`, when the authorize URL carried its challenge.
  - `scope:`, and `grant_type:` (default `"authorization_code"`).
  - `ssrf_check:` on by default, so a token endpoint on a private address is refused with `{:error, {:ssrf, reason}}` and never called. Pass `false` only for an endpoint the admin configured, never for one from a user or a remote server.

  A JSON or a form-encoded answer is read. An answer with no `access_token` comes back as `{:error, answer}`, e.g. `{:error, %{"error" => "invalid_grant"}}`, and a failed request as `{:error, reason}`. It doesn't refresh tokens.
  """
  def exchange_code(token_uri, code, opts \\ []) do
    body =
      %{
        grant_type: opts[:grant_type] || "authorization_code",
        code: code,
        redirect_uri: opts[:redirect_uri],
        client_id: opts[:client_id] || cimd_client_id(),
        client_secret: opts[:client_secret],
        code_verifier: opts[:code_verifier],
        scope: opts[:scope]
      }
      |> Bonfire.Common.Enums.filter_empty(%{})
      |> URI.encode_query()

    with {:ok, %{body: answer}} <-
           Bonfire.Common.HTTP.post(
             token_uri,
             body,
             [
               {"content-type", "application/x-www-form-urlencoded"},
               {"accept", "application/json"}
             ],
             ssrf_check: Keyword.get(opts, :ssrf_check, true)
           ) do
      case decode_token_answer(answer) do
        %{"access_token" => _} = token_data -> {:ok, token_data}
        other -> {:error, other}
      end
    end
  end

  # RFC 6749 says JSON, but some servers answer form-encoded
  defp decode_token_answer(answer) when is_binary(answer) do
    case Jason.decode(answer) do
      {:ok, data} -> data
      _ -> URI.decode_query(answer)
    end
  end

  defp decode_token_answer(answer), do: answer

  @doc """
  A new PKCE pair (RFC 7636) as `{verifier, challenge}`, with the S256 method: the challenge goes in the authorize URL with `code_challenge_method=S256`, and the verifier, kept on this server, goes with the code exchange (`exchange_code/3`'s `code_verifier:`). The verifier is 64 URL-safe characters, within the 43 to 128 that RFC 7636 allows. The plain method is not offered.
  """
  def pkce_pair do
    verifier = Bonfire.Common.Text.random_string(64)
    {verifier, Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false)}
  end

  @doc """
  The CIMD document for this instance as an OAuth client.
  Served at `/.well-known/oauth-client`.
  """
  def cimd_document do
    base_url = Bonfire.Common.URIs.base_url()

    %{
      "client_id" => cimd_client_id(),
      "client_name" =>
        (Bonfire.Common.Config.get([:ui, :theme, :instance_name]) ||
           Bonfire.Common.Config.get([:bonfire, :app_name], "Bonfire")) <>
          " (#{URI.parse(base_url).host})",
      "client_uri" => base_url,
      "redirect_uris" => all_redirect_uris(),
      "grant_types" => ["authorization_code", "refresh_token"],
      "response_types" => ["code"],
      "token_endpoint_auth_method" => "none",
      "application_type" => "web"
    }
  end

  def open_id_connect_providers do
    Config.get([:bonfire_open_id, :openid_connect_providers], [])
    |> Enum.map(fn {provider, config} ->
      {provider, config |> Enum.into(%{redirect_uri: provider_url(provider, :openid)})}
    end)
  end

  def oauth2_providers do
    Config.get([:bonfire_open_id, :oauth2_providers], [])
    |> debug("Fetched OAuth2 providers in #{Config.repo()}")
    |> Enum.map(fn {provider, config} ->
      {provider, config |> Enum.into(%{redirect_uri: provider_url(provider, :oauth)})}
    end)
  end

  @doc "OAuth2 providers (which have no `email_verified` claim) trusted to link a sign-in to an existing local account by matching email, as strings. Empty by default: any other provider never links by email."
  def trusted_oauth2_email_providers do
    Config.get([:bonfire_open_id, :trusted_oauth2_email_providers], [])
    |> List.wrap()
    |> Enum.map(&to_string/1)
  end

  def providers() do
    open_id_connect_providers() ++ oauth2_providers()
  end

  def providers_for(source \\ :login) do
    providers()
    |> Enum.reject(fn {_provider, config} ->
      source == :signup and config[:only_supports_login]
    end)
  end

  def provider_config(provider) do
    with provider when is_atom(provider) <- Types.maybe_to_atom(provider) do
      ed(open_id_connect_providers(), provider, nil) || ed(oauth2_providers(), provider, nil)
    end
  end

  def providers_authorization_urls(source \\ :login) do
    for {provider, config} <- providers_for(source) do
      {
        config[:display_name] || provider,
        config[:redirect_uri]
        #  provider_url(provider, :openid)
      }
    end
  end

  defp provider_url(provider, type) do
    "#{Bonfire.Common.URIs.base_url()}/#{type}/client/#{provider}"
  end

  def link_provider_token(current_user, provider, provider_token) do
    case Bonfire.Common.Cache.get(provider_token) do
      {:ok, %{} = provider_params} ->
        link_provider_alias(current_user, provider, provider_config(provider), provider_params)

        Bonfire.Common.Cache.remove(provider_token)

      other ->
        err(other, "No data for token #{inspect(provider_token)}")
        :ok
    end
  end

  # token response keys (RFC 6749 §5.1, OIDC Core §3.1.3.3): stored on the link only for providers that act for the user after sign-in
  @token_keys ~w(access_token refresh_token id_token token_type expires_in refresh_token_expires_in refresh_expires_in scope)

  # ORCID (adding works to the user's record) and Zenodo (publishing deposits) call the provider with the user's token after sign-in. Listed here rather than only in their config, so their tokens are kept (and not scrubbed) even when their env isn't set
  @token_storing_providers ~w(orcid zenodo)

  @doc "Providers whose tokens are kept on the link, as strings: ORCID, Zenodo, and any provider configured with `store_tokens: true`."
  def providers_storing_tokens do
    configured =
      for {provider, config} <- providers(), config[:store_tokens], do: to_string(provider)

    Enum.uniq(@token_storing_providers ++ configured)
  end

  # TODO: keep provider tokens in a secrets store (owner-only, encrypted) instead of the link's Media metadata
  def link_provider_alias(current_user, provider, provider_config, params) do
    params =
      if provider_config[:store_tokens] || to_string(provider) in providers_storing_tokens(),
        do: params,
        else: Map.drop(params, @token_keys)

    user_external_url(params, provider_config)
    ~> Utils.maybe_apply(Bonfire.Social.Graph.Aliases, :add, [
      current_user,
      {:provider, provider, provider_config[:display_name], ..., params},
      [update_existing: true]
    ])
  end

  @doc "Removes provider tokens from links saved before `link_provider_alias/4` dropped them, except for `providers_storing_tokens/0`."
  def scrub_stored_provider_tokens(repo) do
    # tokens sit under the provider's key; only alias-linked Media are scanned, via the edges' `table_id` index
    repo.query!(
      """
      UPDATE bonfire_files_media SET metadata = (
        SELECT jsonb_object_agg(k, CASE WHEN jsonb_typeof(v) = 'object' AND NOT k = ANY($3::text[]) THEN v - $1::text[] ELSE v END)
        FROM jsonb_each(metadata) AS e(k, v))
      WHERE id IN (SELECT object_id FROM bonfire_data_edges_edge WHERE table_id = $2)
        AND EXISTS (
          SELECT 1 FROM jsonb_each(metadata) AS e(k, v)
          WHERE jsonb_typeof(v) = 'object' AND NOT k = ANY($3::text[])
            AND (v ? 'access_token' OR v ? 'refresh_token' OR v ? 'id_token'))
      """,
      [
        @token_keys,
        Needle.ULID.dump!(Bonfire.Data.Identity.Alias.__pointers__(:table_id)),
        providers_storing_tokens()
      ]
    )
  end

  def user_external_url(%{"html_url" => url} = _params, _provider_config)
      when is_binary(url) do
    {:ok, url}
  end

  def user_external_url(%{"url" => url} = _params, _provider)
      when is_binary(url) do
    {:ok, url}
  end

  def user_external_url(%{"iss" => base_url, "sub" => external_id} = _params, _provider)
      when is_binary(base_url) and is_binary(external_id) do
    #  support ORCID.org
    {:ok, "#{base_url}/#{external_id}"}
  end

  def user_external_url(params, provider_config)
      when is_map(provider_config) or is_list(provider_config) do
    case provider_config[:profile_url_pattern] do
      nil ->
        fallback_external_url(params, provider_config)

      pattern ->
        # Find all placeholders in the pattern
        placeholders =
          Regex.scan(~r/{([^}]+)}/, pattern, capture: :all_but_first)
          |> Enum.map(&List.first/1)

        # Check if any placeholders are present and non-empty in params
        if Enum.any?(placeholders, fn key ->
             value = Map.get(params, key)
             is_binary(value) and value != ""
           end) do
          replaced =
            Regex.replace(~r/{([^}]+)}/, pattern, fn _, key ->
              URI.encode(to_string(Map.get(params, key)))
            end)

          {:ok, replaced}
        else
          fallback_external_url(params, provider_config)
        end
    end
  end

  def user_external_url(params, _) do
    error(params, l("Not able to find the user profile URL in the data provided"))
  end

  defp fallback_external_url(params, provider_config) do
    with id when not is_nil(id) <- Map.get(params, "id") || Map.get(params, "user_id"),
         uri when is_binary(uri) <-
           provider_config[:authorize_uri] || provider_config[:access_token_uri],
         %URI{host: host, scheme: scheme} = URI.parse(uri),
         true <- is_binary(host) and is_binary(scheme) do
      {:ok, "#{scheme}://#{host}#user_id=#{id}"}
    else
      e ->
        warn(e, "Not able to generate fallback url")
        error(params, l("Not able to find the user profile URL in the data provided"))
    end
  end
end
