defmodule Bonfire.OpenID.OIDCDance do
  # use Patch, only: []

  import ExUnit.Assertions
  # import Bonfire.OpenID.DanceCase

  use Arrows
  import Untangle
  import Bonfire.Common.Config, only: [repo: 0]
  use Bonfire.Common.E
  use Bonfire.Common.Config
  alias Bonfire.Common.TestInstanceRepo
  alias Bonfire.OpenID.Provider.ClientApps

  # One discovery URI per client. `openid_connect` caches a discovery document together with its JWKS under the URI it was fetched from, and every test signs with a newly created client's key, so a URI shared between tests would hand one test's key set to the next. Its cache cannot be cleared from outside: `OpenIDConnect.Document.Cache.flush/1` returns the contents without removing them. The provider ignores the query string.
  def per_client_discovery_uri(instance, client_id),
    do: "#{instance}/.well-known/openid-configuration?client=#{client_id}"

  def setup do
    client_id = Faker.UUID.v4()
    main_instance = "http://localhost:4000"
    secondary_instance = "http://localhost:4002"
    redirect_uri = "#{main_instance}/openid/client/" <> client_id
    discovery_document_uri = per_client_discovery_uri(secondary_instance, client_id)

    # Create client with OpenID Connect scopes
    client =
      TestInstanceRepo.apply(fn ->
        %Boruta.Ecto.Client{id: ^client_id} =
          ClientApps.init_test_client_app(client_id, %{
            name:
              "Test OIDC Dance Client (primary instance, configured on provider (secondary instance), redirecting to client (main instance)",
            redirect_uris: [redirect_uri],
            supported_scopes: ["openid", "profile", "email", "identity", "data:public"]
          })
          |> debug("client created")
      end)

    # Setup provider configuration
    {provider_key, provider_config} =
      build_provider_config(client, discovery_document_uri)

    Config.put([:bonfire_open_id, :openid_connect_providers], [{provider_key, provider_config}])

    %{
      client: client,
      client_id: client_id,
      redirect_uri: redirect_uri,
      main_instance: main_instance,
      secondary_instance: secondary_instance,
      discovery_document_uri: discovery_document_uri
    }
  end

  def teardown(client) do
    Config.delete(:openid_connect_providers, :bonfire_open_id)

    TestInstanceRepo.apply(fn ->
      repo().delete(client)
    end)
  end

  def test_oidc_flow(
        %{
          client: client,
          redirect_uri: redirect_uri,
          main_instance: main_instance,
          secondary_instance: secondary_instance,
          discovery_document_uri: discovery_document_uri
        } = context,
        opts
      ) do
    # Override provider configuration (to apply opts)
    {provider_key, provider_config} =
      build_provider_config(client, discovery_document_uri, opts)

    Config.put([:bonfire_open_id, :openid_connect_providers], [{provider_key, provider_config}])

    # Perform authentication flow
    client_name = opts[:client_name] || client.name

    auth_url =
      case opts[:flow_type] do
        # the test exchanges the code itself, so it needs the verifier: the authorize URL is built here with its own PKCE pair rather than by this instance's client (which keeps its verifier in the browser session)
        :authorization_code_pkce -> pkce_auth_url(provider_config, redirect_uri)
        _ -> get_auth_url(client_name)
      end

    req = create_req_client(main_instance)
    login_response = perform_login_flow(req, auth_url, context)

    req = create_req_client(secondary_instance)

    # Handle different flow types
    case opts[:flow_type] do
      :implicit ->
        test_implicit_flow_completion(login_response, secondary_instance, opts)

      :authorization_code ->
        test_authorization_code_flow_completion(
          login_response,
          client,
          redirect_uri,
          discovery_document_uri,
          req,
          secondary_instance,
          opts
        )

      # Add this case
      :authorization_code_pkce ->
        test_authorization_code_flow_completion(
          login_response,
          client,
          redirect_uri,
          discovery_document_uri,
          req,
          secondary_instance,
          opts
        )
    end

    verify_discovery_document(discovery_document_uri, secondary_instance)
  end

  def build_provider_config(client, discovery_document_uri, opts \\ []) do
    client_name = opts[:client_name] || client.name
    provider_key = client.id

    base_config = [
      display_name: client_name,
      client_id: client.id,
      client_secret: client.secret,
      discovery_document_uri: discovery_document_uri,
      response_type: opts[:response_type] || "code",
      scope: opts[:scope] || "openid profile email identity data:public"
    ]

    {provider_key, base_config}
  end

  # The provider's authorize URL with a new PKCE pair, its verifier kept for `exchange_code_for_tokens_pkce/7`
  def pkce_auth_url(provider_config, redirect_uri) do
    {code_verifier, code_challenge} = generate_pkce_params()
    Process.put(:pkce_code_verifier, code_verifier)

    {:ok, url} =
      apply_with_repo_sync(fn ->
        OpenIDConnect.authorization_uri(Map.new(provider_config), redirect_uri, %{
          "state" => Bonfire.Common.Text.random_string(),
          "nonce" => Bonfire.Common.Text.random_string(),
          "code_challenge" => code_challenge,
          "code_challenge_method" => "S256"
        })
      end)

    url
  end

  def generate_pkce_params do
    {code_verifier, code_challenge} = Bonfire.OpenID.Client.pkce_pair()

    debug(code_verifier, "PKCE code_verifier")
    debug(code_challenge, "PKCE code_challenge")

    {code_verifier, code_challenge}
  end

  # DRY: Handle implicit flow completion
  def test_implicit_flow_completion(login_response, instance, _opts) do
    fragment_params = extract_fragment_params(login_response)

    access_token = fragment_params["access_token"]
    id_token = fragment_params["id_token"]

    debug(fragment_params, "fragment_params")
    assert access_token, "Should receive access token in redirect fragment"
    assert id_token, "Should receive ID token in redirect fragment"

    verify_userinfo_endpoint(instance, access_token)
  end

  def test_authorization_code_flow_completion(
        login_response,
        client,
        redirect_uri,
        discovery_document_uri,
        req,
        instance,
        opts
      ) do
    # Extract and exchange authorization code
    query_params = extract_query_params(login_response)
    auth_code = query_params["code"]

    assert auth_code,
           debug(query_params, "Should receive authorization code") &&
             "Should receive authorization code"

    # Get tokens (with or without PKCE)
    {:ok, token_response} =
      case opts.flow_type do
        :authorization_code_pkce ->
          # Get code verifier from context (stored during auth URL generation)
          code_verifier = ProcessTree.get(:pkce_code_verifier)

          exchange_code_for_tokens_pkce(
            discovery_document_uri,
            req,
            client,
            auth_code,
            redirect_uri,
            code_verifier
          )

        _ ->
          exchange_code_for_tokens(discovery_document_uri, req, client, auth_code, redirect_uri)
      end

    assert %{
             "access_token" => access_token,
             "id_token" => id_token
           } = token_response.body

    assert access_token, "Should receive access token"
    assert id_token, "Should receive ID token"

    # Verify claims if specified
    if verify_claims = opts[:verify_claims] do
      verify_id_token_claims(id_token, verify_claims)
      verify_userinfo_claims(instance, access_token, verify_claims)
    else
      verify_userinfo_endpoint(instance, access_token)
    end

    # Test cross-instance scenarios if requested
    if opts[:test_cross_instance] do
      test_cross_instance_user_info(id_token, access_token, instance)
    end
  end

  def exchange_code_for_tokens_pkce(
        discovery_document_uri,
        req,
        client,
        auth_code,
        redirect_uri,
        code_verifier,
        opts \\ %{}
      ) do
    {:ok, discovery_response} =
      apply_with_repo_sync(fn -> Req.get(discovery_document_uri) end)
      |> debug("fetched discovery document for PKCE token exchange")

    token_endpoint = discovery_response.body["token_endpoint"]

    base_params = %{
      grant_type: "authorization_code",
      client_id: client.id,
      code: auth_code,
      redirect_uri: redirect_uri,
      # PKCE code verifier
      code_verifier: code_verifier
    }

    # Only add client_secret for confidential clients
    token_params =
      if opts[:public_client] || not client.confidential do
        base_params
      else
        Map.put(base_params, :client_secret, client.secret)
      end

    apply_with_repo_sync(fn -> Req.post(req, url: token_endpoint, form: token_params) end)
  end

  # Simple cross-instance user info test
  def test_cross_instance_user_info(id_token, access_token, instance) do
    # Extract user identity from ID token
    user_identity = extract_user_identity(id_token)
    debug(user_identity, "user identity from ID token")

    # Fetch user info from remote instance
    {:ok, userinfo_response} =
      apply_with_repo_sync(fn ->
        Req.get(
          "#{instance}/openid/userinfo",
          headers: [
            {"authorization", "Bearer #{access_token}"},
            {"user-agent", "Bonfire-Federation/1.0"}
          ]
        )
      end)

    userinfo = map_or_decode_jwt(userinfo_response.body)
    debug(userinfo, "cross-instance userinfo")

    # Verify consistency
    assert user_identity["sub"] == userinfo["sub"],
           "Subject should match between ID token and userinfo"

    assert user_identity["iss"], "Should have issuer (home instance) information"

    # Create canonical user ID for federation
    home_instance = user_identity["iss"]
    canonical_id = "#{user_identity["sub"]}@#{Bonfire.Common.URIs.base_domain(home_instance)}"
    debug(canonical_id, "canonical federated user ID")

    debug("Cross-instance user info test successful!")
  end

  # Simple helper to extract key identity info
  def extract_user_identity(id_token) do
    [_header, payload, _signature] = String.split(id_token, ".")

    payload =
      case rem(String.length(payload), 4) do
        0 -> payload
        n -> payload <> String.duplicate("=", 4 - n)
      end

    payload
    |> Base.decode64!()
    |> Jason.decode!()
    |> Map.take(["sub", "iss", "aud", "preferred_username", "email"])
  end

  # DRY: Code exchange helper
  def exchange_code_for_tokens(discovery_document_uri, req, client, auth_code, redirect_uri) do
    {:ok, discovery_response} =
      apply_with_repo_sync(fn -> Req.get(discovery_document_uri) end)
      |> debug("fetched discovery document")

    token_endpoint = discovery_response.body["token_endpoint"]

    token_params = %{
      grant_type: "authorization_code",
      client_id: client.id,
      client_secret: client.secret,
      code: auth_code,
      redirect_uri: redirect_uri
    }

    apply_with_repo_sync(fn -> Req.post(req, url: token_endpoint, form: token_params) end)
  end

  # DRY: Dynamic registration flow
  def test_dynamic_registration_flow(
        registration_endpoint,
        main_instance,
        secondary_instance,
        context
      ) do
    redirect_uri = "#{main_instance}/openid/client/dynamic_test_oidc_provider"

    req = create_req_client(secondary_instance)

    # Register client with the matching redirect URI
    {client_id, client_secret, registration_access_token, registration_client_uri} =
      perform_dynamic_registration(req, registration_endpoint, redirect_uri)

    # Test the registered client works
    test_dynamic_client_auth_flow(
      client_id,
      client_secret,
      redirect_uri,
      main_instance,
      secondary_instance,
      context
    )

    # Test client management endpoints
    test_client_configuration_retrieval(registration_client_uri, registration_access_token)

    test_client_configuration_update(registration_client_uri, registration_access_token, %{
      "client_name" => "Updated Dynamic Client Name"
    })
  end

  @doc """
  Exchanges username and password for tokens using the password grant.
  """
  def exchange_password_for_tokens(
        req,
        token_endpoint,
        client_id,
        client_secret,
        username,
        password,
        scope \\ "openid profile email offline_access"
      ) do
    Req.post(
      req,
      url: token_endpoint,
      form:
        [
          grant_type: "password",
          client_id: client_id,
          client_secret: client_secret,
          username: username,
          password: password,
          scope: scope
        ]
        |> debug("Password grant form")
    )
    |> debug("Password grant result")
    |> case do
      {:ok, %{status: 200, body: %{"access_token" => access_token}}} -> {:ok, access_token}
      other -> error(other)
    end
  end

  # DRY: Perform dynamic registration - now accepts redirect_uri parameter
  def perform_dynamic_registration(req, registration_endpoint, redirect_uri) do
    registration_request = %{
      # Use the passed redirect_uri
      "redirect_uris" => [redirect_uri],
      "client_name" => "Dynamically Registered Test Client",
      "grant_types" => ["authorization_code", "implicit", "password"],
      "response_types" => ["code", "id_token", "token", "id_token token"],
      "scope" => "openid profile email identity data:public",
      "application_type" => "web",
      "subject_type" => "public",
      "id_token_signed_response_alg" => "RS256"
      # "userinfo_signed_response_alg" => "none"
    }

    {:ok, registration_response} =
      apply_with_repo_sync(fn ->
        Req.post(req,
          url: registration_endpoint,
          json: registration_request,
          headers: [{"content-type", "application/json"}]
        )
      end)

    assert registration_response.status in [200, 201], "Dynamic registration should succeed"

    %{
      "client_id" => client_id,
      "client_secret" => client_secret,
      "registration_access_token" => registration_access_token,
      "registration_client_uri" => registration_client_uri
    } = registration_response.body

    debug(client_id, "dynamically registered client_id")
    debug(redirect_uri, "registered redirect_uri")
    assert client_id, "Should receive client_id"
    assert client_secret, "Should receive client_secret"
    assert registration_access_token, "Should receive registration access token"

    {client_id, client_secret, registration_access_token, registration_client_uri}
  end

  def perform_dynamic_registration_public_client(req, registration_endpoint, redirect_uri) do
    registration_request = %{
      "redirect_uris" => [redirect_uri],
      "client_name" => "Dynamically Registered Public Test Client",
      "grant_types" => ["authorization_code"],
      "response_types" => ["code"],
      "scope" => "openid profile email identity data:public",
      "application_type" => "web",
      "token_endpoint_auth_method" => "none"
    }

    {:ok, registration_response} =
      apply_with_repo_sync(fn ->
        Req.post(req,
          url: registration_endpoint,
          json: registration_request,
          headers: [{"content-type", "application/json"}]
        )
      end)

    assert registration_response.status in [200, 201], "Public client registration should succeed"

    body = registration_response.body
    assert body["client_id"], "Should receive client_id"
    refute Map.has_key?(body, "client_secret"), "Public client MUST NOT receive a client_secret"
    assert body["token_endpoint_auth_method"] == "none", "Should confirm public auth method"

    {body["client_id"], body["registration_access_token"], body["registration_client_uri"]}
  end

  # Helper function to test the dynamically registered client
  def test_dynamic_client_auth_flow(
        client_id,
        client_secret,
        redirect_uri,
        main_instance,
        secondary_instance,
        context
      ) do
    # Configure provider with dynamically registered client
    discovery_document_uri = per_client_discovery_uri(secondary_instance, client_id)

    # Use a consistent provider key that won't generate a new unique number
    provider_config = [
      dynamic_test_oidc_provider: [
        display_name: "Dynamically Registered Test Client",
        client_id: client_id,
        client_secret: client_secret,
        discovery_document_uri: discovery_document_uri,
        response_type: "code",
        scope: "openid profile email identity data:public"
      ]
    ]

    Config.put([:bonfire_open_id, :openid_connect_providers], provider_config)

    # Test authorization code flow with dynamic client
    auth_url =
      Bonfire.OpenID.Client.providers_authorization_urls()
      |> ed("Dynamically Registered Test Client", nil)
      |> debug("dynamic client auth_url")

    req = create_req_client(main_instance)
    login_response = perform_login_flow(req, auth_url, context)

    # Extract and exchange authorization code
    query_params = extract_query_params(login_response)
    auth_code = query_params["code"]

    assert auth_code,
           debug(query_params, "Dynamic client should receive authorization code") &&
             "Dynamic client should receive authorization code"

    # Exchange code for tokens using the same redirect_uri
    {:ok, discovery_response} =
      apply_with_repo_sync(fn -> Req.get(discovery_document_uri) end)
      |> debug("fetched discovery document for dynamic client token exchange")

    token_endpoint = discovery_response.body["token_endpoint"]

    token_params = %{
      grant_type: "authorization_code",
      client_id: client_id,
      client_secret: client_secret,
      code: auth_code,
      # Use the same redirect_uri that was registered
      redirect_uri: redirect_uri
    }

    req = create_req_client(secondary_instance)

    {:ok, token_response} =
      apply_with_repo_sync(fn ->
        Req.post(req,
          url: token_endpoint,
          form: token_params
        )
      end)

    # Verify tokens received
    assert %{
             "access_token" => access_token,
             "id_token" => id_token
           } = token_response.body

    assert access_token, "Dynamic client should receive access token"
    assert id_token, "Dynamic client should receive ID token"

    # Verify tokens work
    verify_userinfo_endpoint(secondary_instance, access_token)

    debug("Dynamic client authentication flow successful!")
  end

  # DRY: Get registration endpoint
  def get_registration_endpoint(discovery_document_uri) do
    {:ok, discovery_response} =
      apply_with_repo_sync(fn -> Req.get(discovery_document_uri) end)
      |> debug("fetched discovery document")

    case discovery_response.body["registration_endpoint"] do
      nil -> :not_supported
      endpoint -> {:ok, endpoint}
    end
  end

  # DRY: Registration error testing
  def test_registration_error_handling(registration_endpoint, instance) do
    req = create_req_client(instance)

    invalid_registration_request = %{
      # Invalid URI format
      "redirect_uris" => ["invalid-uri"],
      "client_name" => "Invalid Test Client",
      "grant_types" => ["authorization_code"],
      "response_types" => ["code"],
      "scope" => "openid"
    }

    {:ok, error_response} =
      apply_with_repo_sync(fn ->
        Req.post(req,
          url: registration_endpoint,
          json: invalid_registration_request,
          headers: [{"content-type", "application/json"}]
        )
      end)

    assert error_response.status == 400, "Invalid registration should return 400"
    assert %{"error" => error_type} = error_response.body
    assert error_type in ["invalid_redirect_uri", "invalid_client_metadata"]

    debug("Proper error handling for invalid registration: #{error_type}")
  end

  # Helper function to verify ID token claims
  def verify_id_token_claims(id_token, _expected_scopes) do
    # Decode the JWT (you might want to verify signature in production)
    [_header, payload, _signature] = String.split(id_token, ".")

    # Add padding if needed for base64 decoding
    payload =
      case rem(String.length(payload), 4) do
        0 -> payload
        n -> payload <> String.duplicate("=", 4 - n)
      end

    claims =
      payload
      |> Base.decode64!()
      |> Jason.decode!()
      |> info("ID token claims")

    # Verify standard OpenID Connect claims
    assert claims["iss"], "ID token should have issuer claim"
    assert claims["sub"], "ID token should have subject claim"
    assert claims["aud"], "ID token should have audience claim"
    assert claims["exp"], "ID token should have expiration claim"
    assert claims["iat"], "ID token should have issued at claim"

    # TODO: if we add more claims

    # profile_claims = ["name", "given_name", "family_name", "nickname", "picture", "website"]

    # # Verify scope-specific claims
    # if "profile" in expected_scopes do
    #   # Should have profile-related claims
    #   profile_present = Enum.any?(profile_claims, &Map.has_key?(claims, &1))
    #   assert profile_present, debug(profile_claims, "profile_claims") && "ID token should contain profile claims when profile scope requested"
    # end

    # if "email" in expected_scopes do
    #   # Should have email-related claims
    #   assert claims["email"] || claims["email_verified"], "ID token should contain email claims when email scope requested"
    # end

    # # Verify claims are NOT present for ungranted scopes
    # if "profile" not in expected_scopes do
    #   profile_absent = Enum.all?(profile_claims, &(not Map.has_key?(claims, &1)))
    #   # Note: Some servers might still include basic profile info, so this might be optional
    #   debug("Profile claims absent: #{profile_absent}")
    # end

    claims
  end

  # Helper function to verify userinfo endpoint claims
  def verify_userinfo_claims(instance, access_token, expected_scopes) do
    {:ok, userinfo_response} =
      apply_with_repo_sync(fn ->
        Req.get(
          "#{instance}/openid/userinfo",
          headers: [{"authorization", "Bearer #{access_token}"}]
        )
      end)

    userinfo =
      map_or_decode_jwt(userinfo_response.body)
      |> debug("Userinfo claims")

    # Should always have sub claim
    assert userinfo["sub"], "Userinfo should always have sub claim"

    # Verify scope-specific claims in userinfo
    if "profile" in expected_scopes do
      profile_claims = ["name", "given_name", "family_name", "nickname", "picture", "website"]
      profile_present = Enum.any?(profile_claims, &Map.has_key?(userinfo, &1))
      # Note: Profile claims in userinfo might be optional depending on user data
      debug("Profile claims present in userinfo: #{profile_present}")
    end

    if "email" in expected_scopes do
      email_present = userinfo["email"] || userinfo["email_verified"]
      # Note: Email claims might be optional depending on user data
      debug("Email claims present in userinfo: #{!!email_present}")
    end

    userinfo
  end

  # Test retrieving client configuration
  def test_client_configuration_retrieval(registration_client_uri, registration_access_token) do
    {:ok, config_response} =
      apply_with_repo_sync(fn ->
        Req.get(registration_client_uri,
          headers: [{"authorization", "Bearer #{registration_access_token}"}]
        )
      end)

    assert config_response.status == 200,
           debug(config_response, "Should retrieve client configuration") &&
             "Should retrieve client configuration"

    config_data = config_response.body

    assert %{
             "client_id" => _,
             "client_name" => _,
             "redirect_uris" => _
           } = config_data

    debug("Client configuration retrieval successful")
    config_data
  end

  # Test updating client configuration  
  def test_client_configuration_update(
        registration_client_uri,
        registration_access_token,
        original_config
      ) do
    updated_config = Map.put(original_config, "client_name", "Updated Dynamic Client Name")

    {:ok, update_response} =
      apply_with_repo_sync(fn ->
        Req.put(registration_client_uri,
          json: updated_config,
          headers: [
            {"authorization", "Bearer #{registration_access_token}"},
            {"content-type", "application/json"}
          ]
        )
      end)

    assert update_response.status == 200, "Should update client configuration"

    updated_data = update_response.body
    assert updated_data["client_name"] == "Updated Dynamic Client Name"

    debug("Client configuration update successful")
  end

  # Helper functions
  def get_auth_url(client_name) do
    Bonfire.OpenID.Client.providers_authorization_urls()
    |> ed(client_name, nil)
    |> debug("auth_url")
  end

  def create_req_client(instance) do
    ReqCookieJar.new()

    Req.new(
      base_url: instance,
      retry: false,
      cache: false
    )
    |> ReqCookieJar.attach()
  end

  defdelegate perform_login_flow(req, auth_url, context), to: Bonfire.OpenID.OAuthDance

  def extract_fragment_params(%{headers: headers} = _login_response),
    do: extract_fragment_params(headers["location"] |> List.first())

  def extract_fragment_params(uri) when is_binary(uri) do
    do_extract_params(uri, :fragment)
  end

  def extract_query_params(%{headers: headers} = _login_response),
    do: extract_query_params(headers["location"] |> List.first())

  def extract_query_params(uri) when is_binary(uri) do
    do_extract_params(uri, :query)
  end

  defp do_extract_params(uri, field) do
    uri
    |> URI.parse()
    |> Map.get(field)
    |> case do
      nil -> ""
      query -> query
    end
    |> URI.decode_query()
  end

  def verify_userinfo_endpoint(instance, access_token) do
    {:ok, userinfo_response} =
      apply_with_repo_sync(fn ->
        Req.get(
          "#{instance}/openid/userinfo",
          headers: [{"authorization", "Bearer #{access_token}"}]
        )
      end)

    claims = map_or_decode_jwt(userinfo_response.body)

    assert %{
             "sub" => _
             # "email" => _email,
             # "profile" => _
           } = claims
  end

  def map_or_decode_jwt(contents) do
    case contents do
      %{} = map ->
        map
        |> debug("userinfo response is already a map")

      jwt when is_binary(jwt) ->
        # Decode JWT using JOSE
        case JOSE.JWT.peek_payload(jwt) do
          %JOSE.JWT{
            fields: claims
          } ->
            claims
            |> debug("userinfo JWT decoded to claims")

          other ->
            debug(other, "Failed to peek JWT payload")
            err("Could not decode JWT userinfo response")
        end
    end
  end

  def verify_discovery_document(discovery_document_uri, instance) do
    {:ok, discovery_response} =
      apply_with_repo_sync(fn -> Req.get(discovery_document_uri) end)
      |> debug("fetched discovery document")

    assert %{
             "issuer" => ^instance,
             "authorization_endpoint" => _,
             "token_endpoint" => _,
             "userinfo_endpoint" => _,
             "jwks_uri" => _,
             "scopes_supported" => scopes
           } = discovery_response.body

    assert "openid" in scopes, "OpenID scope should be supported"

    # Check for optional dynamic registration support
    case discovery_response.body["registration_endpoint"] do
      nil ->
        debug("Server does not support dynamic client registration")

      registration_endpoint ->
        debug("Server supports dynamic client registration at: #{registration_endpoint}")

        assert String.starts_with?(registration_endpoint, instance),
               "Registration endpoint should be on same server"
    end

    # Verify JWT signing keys are available
    jwks_uri = discovery_response.body["jwks_uri"]
    {:ok, jwks_response} = apply_with_repo_sync(fn -> Req.get(jwks_uri) end)
    assert %{"keys" => _} = jwks_response.body

    # Check for other optional endpoints
    optional_endpoints = ["end_session_endpoint", "check_session_iframe", "revocation_endpoint"]

    for endpoint <- optional_endpoints do
      case discovery_response.body[endpoint] do
        nil -> debug("Server does not support #{endpoint}")
        uri -> debug("Server supports #{endpoint} at: #{uri}")
      end
    end

    {:ok, Map.merge(jwks_response.body, discovery_response.body)}
  end

  @doc """
  Fetches JWKS endpoint and validates response format and key structure.

  Verifies:
  - Endpoint returns 200 status
  - Response contains "keys" array
  - Each key has required JWK fields (kid, kty, n, e for RSA)
  - Keys are decodable
  """
  def verify_jwks_endpoint(instance) do
    {:ok, jwks_response} = apply_with_repo_sync(fn -> Req.get("#{instance}/openid/jwks") end)

    assert jwks_response.status == 200,
           "JWKS endpoint should return 200"

    assert %{"keys" => keys} = jwks_response.body,
           "JWKS response should contain 'keys' array"

    assert is_list(keys) and length(keys) > 0,
           "Keys should be a non-empty array"

    # Validate each key
    Enum.each(keys, &verify_jwk_key_format/1)

    debug(keys, "JWKS keys verified")
  end

  @doc """
  Validates a single JWK key has required fields per OpenID Connect spec.

  For RSA keys (kty: RSA), requires: kid, kty, n, e
  """
  def verify_jwk_key_format(key) do
    assert is_map(key), "JWK key should be a map"
    assert key["kid"], "JWK key should have 'kid' (Key ID)"
    assert key["kty"], "JWK key should have 'kty' (Key Type)"

    case key["kty"] do
      "RSA" ->
        assert key["n"], "RSA key should have 'n' (modulus)"
        assert key["e"], "RSA key should have 'e' (exponent)"

      "EC" ->
        assert key["crv"], "EC key should have 'crv' (curve)"
        assert key["x"], "EC key should have 'x' coordinate"
        assert key["y"], "EC key should have 'y' coordinate"

      other ->
        debug(other, "Unsupported key type")
    end

    debug(key["kid"], "JWK key format verified")
  end

  @doc """
  Fetches and validates Userinfo endpoint response.

  Verifies:
  - Endpoint returns 200 with Bearer token
  - Response contains 'sub' claim (required by spec)
  - If response is JWT, verifies signature using JWKS keys
  - Returns decoded claims map
  """
  def verify_userinfo_endpoint_with_keys(instance, access_token, jwks_keys) do
    {:ok, userinfo_response} =
      apply_with_repo_sync(fn ->
        Req.get(
          "#{instance}/openid/userinfo",
          headers: [{"authorization", "Bearer #{access_token}"}]
        )
      end)

    assert userinfo_response.status == 200,
           "Userinfo endpoint should return 200 with valid token"

    userinfo_body = userinfo_response.body

    # Check if response is a JWT string or already-decoded map/JSON
    userinfo =
      cond do
        is_map(userinfo_body) ->
          # Already decoded JSON (Req decoded it for us)
          userinfo_body

        is_binary(userinfo_body) and is_jwt?(userinfo_body) and is_list(jwks_keys) ->
          # JWT string with keys available - verify signature
          verify_userinfo_jwt_signature(userinfo_body, jwks_keys)

        is_binary(userinfo_body) and is_jwt?(userinfo_body) ->
          # JWT string but no keys - just decode without verification
          warn("Userinfo is JWT but no JWKS keys provided for signature verification")
          map_or_decode_jwt(userinfo_body)

        is_binary(userinfo_body) ->
          # Plain JSON string - decode it
          Jason.decode!(userinfo_body)

        true ->
          userinfo_body
      end

    assert is_map(userinfo),
           "Userinfo response should be a map (JSON or decoded JWT)"

    assert userinfo["sub"],
           "Userinfo must contain 'sub' claim per OpenID Connect spec"

    debug(userinfo, "Userinfo endpoint verified")
    userinfo
  end

  @doc """
  Verifies JWT signature of userinfo response using JWKS keys.

  Returns decoded claims if signature is valid, or fails with assertion error.
  """
  def verify_userinfo_jwt_signature(userinfo_jwt, jwks_keys) do
    debug("Userinfo is JWT format, verifying signature with JWKS keys")

    userinfo_claims = verify_jwt_signature(userinfo_jwt, jwks_keys)

    assert is_map(userinfo_claims),
           "Userinfo JWT signature verification should return claims map"

    debug(userinfo_claims, "Userinfo JWT signature verified successfully")
    userinfo_claims
  end

  @doc """
  Checks if a value is a JWT string (has 3 dot-separated parts).

  Returns true if it looks like a JWT, false otherwise.
  """
  def is_jwt?(value) when is_binary(value) do
    case String.split(value, ".") do
      [_header, _payload, _signature] -> true
      _ -> false
    end
  end

  def is_jwt?(_), do: false

  # Private helper to obtain tokens via auth code flow
  defp get_tokens_via_auth_code_flow(context, opts) do
    %{
      client: client,
      redirect_uri: redirect_uri,
      main_instance: main_instance,
      secondary_instance: secondary_instance,
      discovery_document_uri: discovery_document_uri
    } = context

    # Perform authentication flow
    client_name = opts[:client_name] || client.name
    auth_url = get_auth_url(client_name)
    req = create_req_client(main_instance)
    login_response = perform_login_flow(req, auth_url, context)

    # Extract and exchange authorization code
    query_params = extract_query_params(login_response)
    auth_code = query_params["code"]

    assert auth_code,
           "Should receive authorization code"

    # Exchange code for tokens
    {:ok, token_response} =
      exchange_code_for_tokens(discovery_document_uri, req, client, auth_code, redirect_uri)

    assert %{
             "access_token" => access_token,
             "id_token" => id_token
           } = token_response.body

    debug(access_token, "access_token obtained")
    debug(id_token, "id_token obtained")

    {access_token, id_token, secondary_instance}
  end

  @doc """
  Verifies a JWT signature using JWKS keys.

  Extracts the `kid` from JWT header and attempts to verify signature:
  - First tries to find matching key by `kid`
  - If `kid` not found, logs warning and tries all keys
  - Returns decoded claims if ANY key successfully verifies signature
  - Raises assertion error if no key can verify the signature
  """
  def verify_jwt_signature(jwt, jwks_keys) when is_binary(jwt) and is_list(jwks_keys) do
    # Normalize JWT string (strip surrounding quotes/whitespace that some responses include)
    jwt = sanitize_jwt(jwt)

    # Extract JWT header to get kid
    [header_b64, _payload_b64, _signature_b64] =
      String.split(jwt, ".")
      |> debug("Splitting JWT into parts")

    header =
      header_b64
      |> add_base64_padding()
      |> Base.decode64!()
      |> Jason.decode!()
      |> debug("Decoded JWT header")

    Enum.map(jwks_keys, & &1["kid"])
    |> debug("Available JWKS kids")

    Enum.map(jwks_keys, & &1["x5t"])
    |> debug("Available JWKS x5t")

    Enum.map(jwks_keys, & &1["x5t#S256"])
    |> debug("Available JWKS x5t#S256")

    kid = header["kid"]

    # Normalize helper
    normalize = fn
      nil ->
        nil

      val when is_binary(val) ->
        val |> String.trim() |> String.trim_leading("\"") |> String.trim_trailing("\"")
    end

    # Try exact kid match (normalized), then x5t/x5t#S256, then fallback to trying all keys
    matching_key =
      jwks_keys
      |> Enum.find(fn k ->
        nk = normalize.(k["kid"])
        nk && nk == normalize.(kid)
      end) ||
        jwks_keys
        |> Enum.find(fn k ->
          x5 = k["x5t"] || k["x5t#S256"]
          normalize.(x5) && normalize.(x5) == normalize.(kid)
        end)

    case matching_key do
      nil when is_nil(kid) ->
        debug("No kid in JWT header (or normalized empty), trying all available keys")
        verify_with_all_keys(jwt, jwks_keys, [])

      nil ->
        debug(kid, "JWT kid present but no direct match in JWKS; trying all available keys")
        verify_with_all_keys(jwt, jwks_keys, [])

      matching_key ->
        debug(
          matching_key["kid"] || "matched_via_x5t",
          "Found matching JWKS key, verifying signature"
        )

        verify_jwt_with_key(jwt, matching_key, [matching_key["kid"] || kid])
    end
  end

  # Helper to sanitize JWT strings that may include surrounding quotes/whitespace
  # FIXME: check if the server is returning quoted strings incorrectly
  defp sanitize_jwt(jwt) when is_binary(jwt) do
    jwt
    |> String.trim()
    |> String.trim_leading("\"")
    |> String.trim_trailing("\"")
    |> String.trim_leading("'")
    |> String.trim_trailing("'")
  end

  @doc """
  Attempts to verify JWT signature with a specific JWK key.

  Returns decoded claims if signature is valid, or error tuple with attempted key IDs.
  """
  def verify_jwt_with_key(jwt, jwk_key, attempted_kids \\ []) do
    try do
      # Convert JWK to JOSE key format and verify
      jose_key = JOSE.JWK.from_map(jwk_key)

      case JOSE.JWT.verify(jose_key, jwt) do
        {true, jwt_struct, _} ->
          # Signature valid, extract claims
          jwt_struct.fields
          |> debug("JWT signature verified successfully")

        {false, _jwt_struct, _} ->
          debug("Signature invalid with this key")
          {:error, {:signature_invalid, attempted_kids}}
      end
    rescue
      e ->
        debug(e, "Error verifying JWT with key")
        {:error, {:verification_failed, attempted_kids}}
    end
  end

  @doc """
  Attempts to verify JWT signature using all available JWKS keys.

  Tries each key in sequence, collecting errors. Returns claims if ANY key succeeds,
  or fails with comprehensive error report if none work.
  """
  def verify_with_all_keys(_jwt, [], attempted_kids) do
    # No keys left to try
    assert false,
           "JWT signature could not be verified with any available key. Attempted key IDs: #{inspect(attempted_kids)}"
  end

  def verify_with_all_keys(jwt, [key | remaining_keys], attempted_kids) do
    kid = key["kid"]

    case verify_jwt_with_key(jwt, key, [kid | attempted_kids]) do
      {:error, _reason} ->
        # This key didn't work, try next one
        debug(kid, "JWT signature verification failed with this key, trying next")
        verify_with_all_keys(jwt, remaining_keys, [kid | attempted_kids])

      claims when is_map(claims) ->
        # Success! Return claims
        debug(kid, "JWT signature verification worked with this key")
        claims
    end
  end

  # Helper to add base64 padding
  defp add_base64_padding(b64_string) do
    case rem(String.length(b64_string), 4) do
      0 -> b64_string
      n -> b64_string <> String.duplicate("=", 4 - n)
    end
  end

  @doc """
  Fetches JWKS endpoint and returns the keys for signature verification.

  Verifies:
  - Endpoint returns 200 status
  - Response contains "keys" array
  - Each key has required JWK fields
  """
  def fetch_and_verify_jwks_keys(instance) do
    {:ok, jwks_response} = apply_with_repo_sync(fn -> Req.get("#{instance}/openid/jwks") end)

    assert jwks_response.status == 200,
           "JWKS endpoint should return 200"

    assert %{"keys" => keys} = jwks_response.body,
           "JWKS response should contain 'keys' array"

    assert is_list(keys) and length(keys) > 0,
           "Keys should be a non-empty array"

    # Validate each key
    Enum.each(keys, &verify_jwk_key_format/1)

    debug(keys, "JWKS keys verified and ready for signature verification")
    keys
  end

  @doc """
  Verifies consistency between ID token and Userinfo endpoint claims.

  Verifies ID token signature using JWKS keys, then checks that
  the 'sub' claim matches between ID token and userinfo.
  """
  def verify_id_token_userinfo_consistency(id_token, instance, access_token) do
    # Fetch JWKS keys for signature verification
    jwks_keys = fetch_and_verify_jwks_keys(instance)

    # Verify ID token signature using JWKS keys
    id_token_claims = verify_jwt_signature(id_token, jwks_keys)

    assert is_map(id_token_claims),
           "ID token signature verification should return claims map"

    # Verify userinfo endpoint
    userinfo = verify_userinfo_endpoint_with_keys(instance, access_token, jwks_keys)

    # Compare subject claims
    assert id_token_claims["sub"] == userinfo["sub"],
           "Subject (sub) claim should match between ID token and userinfo"

    debug("ID token signature verified and claims are consistent with userinfo")
  end

  @doc """
  Tests JWKS and Userinfo endpoints together in a single flow.

  Performs an authorization code flow to obtain tokens, then verifies:
  - JWKS endpoint returns valid JWK keys
  - ID token signature is valid using JWKS keys
  - Userinfo endpoint returns required claims
  - Response formats match OpenID Connect spec
  """

  def test_jwks_and_userinfo_flow(context, opts) do
    # Get tokens via authorization code flow
    {access_token, id_token, instance} =
      get_tokens_via_auth_code_flow(context, opts)

    # Raw check: fetch userinfo without Req decoding to detect quoted JWT strings
    req = create_req_client(instance)

    {:ok, raw_resp} =
      apply_with_repo_sync(fn ->
        Req.get(req,
          url: "#{instance}/openid/userinfo",
          headers: [{"authorization", "Bearer #{access_token}"}],
          decode_body: false
        )
      end)

    # Normalize header access (Resp.headers may be map or list)
    content_type =
      case raw_resp.headers do
        %{} = m ->
          Map.get(m, "content-type") || Map.get(m, "Content-Type")

        l when is_list(l) ->
          l
          |> Enum.find_value(fn
            {k, v} when is_binary(k) ->
              if String.downcase(k) == "content-type", do: v, else: nil

            _ ->
              nil
          end)

        _ ->
          nil
      end
      |> List.wrap()
      |> List.first()

    raw_body = to_string(raw_resp.body || "")

    # If server returned a JSON-encoded string (quoted JWT) we want to fail the test and show helpful message
    trimmed = raw_body |> String.trim()

    preview =
      trimmed
      |> String.replace("\n", " ")

    # Detect quoted JWTs even when content-type is application/jwt
    is_json_quoted =
      content_type &&
        String.contains?(String.downcase(content_type), "application/json") &&
        String.starts_with?(trimmed, "\"") &&
        String.ends_with?(trimmed, "\"")

    # JWTs typically start with "eyJ"; detect if the server wrapped that JWT in quotes
    is_jwt_quoted =
      content_type &&
        String.contains?(String.downcase(content_type), "application/jwt") &&
        (String.starts_with?(trimmed, "\"eyJ") ||
           String.starts_with?(trimmed, "\\\"eyJ") ||
           (String.starts_with?(trimmed, "\"") && String.ends_with?(trimmed, "\"") &&
              String.contains?(trimmed, "eyJ")))

    if is_json_quoted || is_jwt_quoted do
      flunk(
        "userinfo endpoint returned a quoted JWT string with content-type #{inspect(content_type)}. " <>
          "The server should return a raw JWT with content-type `application/jwt` (no JSON quoting) or return JSON claims as an object. " <>
          "Preview: #{preview}"
      )
    else
      debug(
        preview,
        "Userinfo endpoint response with content_type #{content_type} looks correctly formatted"
      )
    end

    # Continue with full verification (JWKS + ID token + userinfo)
    verify_id_token_userinfo_consistency(id_token, instance, access_token)

    debug("JWKS and Userinfo flow test successful!")
  end

  @doc """
  Wraps a function call and ensures Boruta.Config.repo() is synced with Config.repo() after the call.
  Use for all Req.get/Req.post calls in tests to avoid global repo contamination.
  """
  def apply_with_repo_sync(fun) when is_function(fun, 0) do
    result = fun.()

    if Boruta.Config.repo() != Bonfire.Common.Config.repo() do
      Bonfire.Common.Config.put([Boruta.Oauth, :repo], Bonfire.Common.Config.repo())
    end

    result
  end
end
