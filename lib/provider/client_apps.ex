defmodule Bonfire.OpenID.Provider.ClientApps do
  use Bonfire.Common.Repo
  use Arrows
  # alias Bonfire.Common.Enums

  defdelegate list_clients, to: Boruta.Ecto.Admin
  defdelegate list_scopes, to: Boruta.Ecto.Admin
  defdelegate list_active_tokens, to: Boruta.Ecto.Admin

  # TODO: put in config
  def default_scopes,
    do: [
      "openid",
      "identity",
      "data:public",
      "follow",
      "profile",
      "email",
      "offline_access",
      "push",
      "admin:read",
      "admin:read:accounts",
      "admin:read:canonical_email_blocks",
      "admin:read:domain_allows",
      "admin:read:domain_blocks",
      "admin:read:email_domain_blocks",
      "admin:read:ip_blocks",
      "admin:read:reports",
      "admin:write",
      "admin:write:accounts",
      "admin:write:canonical_email_blocks",
      "admin:write:domain_allows",
      "admin:write:domain_blocks",
      "admin:write:email_domain_blocks",
      "admin:write:ip_blocks",
      "admin:write:reports",
      "read",
      "read:accounts",
      "read:blocks",
      "read:bookmarks",
      "read:favourites",
      "read:filters",
      "read:follows",
      "read:lists",
      "read:mutes",
      "read:notifications",
      "read:search",
      "read:statuses",
      "write",
      "write:accounts",
      "write:blocks",
      "write:bookmarks",
      "write:conversations",
      "write:favourites",
      "write:filters",
      "write:follows",
      "write:lists",
      "write:media",
      "write:mutes",
      "write:notifications",
      "write:reports",
      "write:statuses"
    ]

  @doc "Every known scope an ordinary client may hold: all of `default_scopes/0` except the `admin:*` ones."
  def non_admin_scopes,
    do: Enum.reject(default_scopes(), &String.starts_with?(&1, "admin:"))

  @doc """
  Turns the scopes a client asks for at registration (a list or a space-separated string) into the scopes it gets.

  Only known scopes are kept. When none are asked for (or none is known), `fallback` applies. `admin:*` scopes are kept only with `allow_admin: true`; even then a user can only authorize them when an instance admin (see `Bonfire.OpenID.authorized_scopes/1`).
  """
  def registrable_scopes(requested, fallback, opts \\ []) do
    known = if opts[:allow_admin], do: default_scopes(), else: non_admin_scopes()

    requested =
      case requested do
        scopes when is_binary(scopes) -> String.split(scopes, ~r/[\s,+]+/, trim: true)
        scopes -> List.wrap(scopes)
      end

    case Enum.filter(requested, &(&1 in known)) |> Enum.uniq() do
      [] -> fallback
      scopes -> scopes
    end
  end

  # Overload to accept attrs for dynamic client creation (e.g., PKCE/public)
  def get_or_new(id_or_name, redirect_uris, attrs \\ %{}) do
    id = id_or_name_to_id(id_or_name)

    case get(id, id_or_name, redirect_uris) do
      nil ->
        redirect_uris = List.wrap(redirect_uris)

        new(Map.merge(%{id: id, name: id_or_name, redirect_uris: redirect_uris}, attrs))

      client ->
        {:ok, client}
    end
  end

  def get_or_new(clauses) do
    case get(clauses) do
      nil -> new(Map.new(clauses))
      client -> {:ok, client}
    end
  end

  def update_redirect_uris(client, redirect_uris)
      when is_list(redirect_uris) do
    update_client(client, %{redirect_uris: redirect_uris})
  end

  def update_redirect_uris(client, redirect_uri)
      when is_binary(redirect_uri) do
    update_redirect_uris(client, [redirect_uri])
  end

  # eg: update_scopes(client, ["openid", "email"])
  def update_scopes(client, scopes \\ default_scopes()) do
    update_client(client, %{
      authorize_scope: true,
      authorized_scopes: scopes_maps(scopes)
    })
  end

  def scopes_maps(scopes \\ default_scopes()) do
    List.wrap(scopes)
    |> Enum.map(fn
      %{name: scope} -> %{name: scope}
      scope -> %{name: scope}
    end)
  end

  def scopes_structs(scopes \\ default_scopes()) do
    List.wrap(scopes)
    |> Enum.map(fn
      %{name: scope} -> %Boruta.Oauth.Scope{name: scope}
      scope -> %Boruta.Oauth.Scope{name: scope}
    end)
  end

  def update_client(%Boruta.Ecto.Client{} = client, %{} = attrs) do
    Boruta.Ecto.Admin.update_client(client, attrs)
  end

  def update_client(client_id, %{} = attrs) when is_binary(client_id) do
    if client = get_by_id(client_id) do
      Boruta.Ecto.Admin.update_client(client, attrs)
    end
  end

  def get(id \\ nil, name, redirect_uri)

  def get(nil, name, redirect_uri) when is_binary(redirect_uri) do
    repo().one(
      from c in Boruta.Ecto.Client, where: ^name == c.name and ^redirect_uri in c.redirect_uris
    )
  end

  def get(nil, name, [redirect_uri]) when is_binary(redirect_uri) do
    get(nil, name, redirect_uri)
  end

  def get(nil, name, redirect_uris) when is_list(redirect_uris) do
    # TODO: compare the arrays regardless of order, checking if all given uris are in the client's redirect_uris (even if it has extra ones configured)?
    repo().one(
      from c in Boruta.Ecto.Client, where: ^name == c.name and ^redirect_uris == c.redirect_uris
    )
  end

  def get(id, _name, _redirect_uri) do
    get_by_id(id)
  end

  def get(id: id) do
    # Boruta.ClientsAdapter.get_client(id)
    get_by_id(id)
  end

  def get(clauses) do
    repo().get_by(Boruta.Ecto.Client, clauses)
  end

  def get_by_id(id) do
    repo().one(from c in Boruta.Ecto.Client, where: ^id == c.id)
  end

  def id_or_name_to_id(id_or_name) do
    cond do
      uuid?(id_or_name) ->
        id_or_name

      true ->
        hash_to_uuid(id_or_name)
    end
  end

  @doc "Define an OAuth client app, providing a name and redirect URI(s)"
  def new(id \\ nil, id_or_name, redirect_uris)

  def new(id, id_or_name, redirect_uris)
      when is_binary(id_or_name) and is_list(redirect_uris) and
             length(redirect_uris) > 0 do
    new(
      %{
        id: id || id_or_name_to_id(id_or_name),
        name: id_or_name,
        redirect_uris: redirect_uris
      }
      |> debug("map")
    )
  end

  def new(id, id_or_name, redirect_uri)
      when is_binary(id_or_name) and is_binary(redirect_uri) do
    new(id, id_or_name, [redirect_uri] |> debug("uri"))
  end

  def new(params) when is_map(params) do
    # Ensure id is a UUID, and store original if not
    id =
      case params[:id] do
        nil ->
          generate_client_id()

        id ->
          if uuid?(id) do
            id
          else
            hash_to_uuid(id)
          end
      end

    # set some defaults
    %{
      # OAuth client_id
      id: id,
      # Display name
      name: Map.get(params, :name) || params[:id] || "Client app",
      access_token_ttl:
        Bonfire.Common.Config.get(
          [:bonfire_open_id, Bonfire.OpenID.Provider.ClientApps, :access_token_ttl],
          div(to_timeout(day: 1), 1_000)
        ),
      authorization_code_ttl:
        Bonfire.Common.Config.get(
          [:bonfire_open_id, Bonfire.OpenID.Provider.ClientApps, :authorization_code_ttl],
          div(to_timeout(minute: 1), 1_000)
        ),
      refresh_token_ttl:
        Bonfire.Common.Config.get(
          [:bonfire_open_id, Bonfire.OpenID.Provider.ClientApps, :refresh_token_ttl],
          div(to_timeout(day: 30), 1_000)
        ),
      id_token_ttl:
        Bonfire.Common.Config.get(
          [:bonfire_open_id, Bonfire.OpenID.Provider.ClientApps, :id_token_ttl],
          div(to_timeout(day: 1), 1_000)
        ),
      # ID token signature algorithm, defaults to "RS512"
      id_token_signature_alg: "RS256",
      # userinfo signature algorithm, defaults to nil (no signature)
      # userinfo_signed_response_alg: "RS256",
      # OAuth client redirect_uris
      redirect_uris: ["#{Bonfire.Common.URIs.base_url()}/oauth/ready"],
      # take following authorized_scopes into account (skip public scopes)
      authorize_scope: true,
      # scopes that are authorized using this client
      # ...existing code...
      authorized_scopes: scopes_maps(non_admin_scopes()),
      # client supported grant types (`password` and `implicit` only for clients that explicitly register them) - NOTE: device not yet supported: https://github.com/malach-it/boruta_auth/issues/46
      supported_grant_types: [
        "client_credentials",
        "authorization_code",
        "refresh_token",
        "revoke",
        "introspect"
      ],
      # PKCE enabled
      pkce: false,
      # require client_secret for refreshing tokens?
      public_refresh_token: false,
      # see OAuth 2.0 confidentiality (requires client secret for some flows)
      confidential: true,
      # require client_secret for revoking tokens?
      public_revoke: true,
      # activate-able client authentication methods
      token_endpoint_auth_methods: [
        "client_secret_basic",
        "client_secret_post",
        "client_secret_jwt",
        "private_key_jwt"
      ]
      # token_endpoint_jwt_auth_alg: nil, # associated to authentication methods, the algorithm to use along
      # jwt_public_key: nil # pem public key to be used with `private_key_jwt` authentication method
    }
    |> Map.merge(params)
    # OAuth client_secret
    |> Map.put_new_lazy(:secret, fn -> SecureRandom.hex(64) end)
    |> Boruta.Ecto.Admin.create_client()
  end

  def init_test_client_app(id \\ "b0f15e02-b0f1-b0f1-b0f1-b0f15eb0f15e", attrs \\ %{}) do
    case get(id: id) do
      nil ->
        new(
          Map.merge(
            %{
              id: id,
              name: "Test client app",
              supported_grant_types: [
                "client_credentials",
                "password",
                "authorization_code",
                "refresh_token",
                "implicit",
                "revoke",
                "introspect"
              ]
            },
            attrs
          )
        )

      client ->
        client
    end
    |> from_ok()
  end

  def prepare_redirect_uris(other) when is_binary(other) do
    [prepare_redirect_uri(other)]
  end

  def prepare_redirect_uris(list) when is_list(list) do
    Enum.map(list, &prepare_redirect_uri/1)
  end

  # def prepare_redirect_uri("com.tapbots.Ivory.19300:/request_token"<>rest) do
  #   "com.tapbots.Ivory.19300://request_token"<>rest
  # end
  def prepare_redirect_uri(uri), do: uri

  def register_dynamic_client(params) do
    # Validate required fields
    with {:ok, validated_params} <-
           params
           |> debug("dynamic client input params")
           |> validate_registration_params()
           |> debug("dynamic client validated input params") do
      registration_access_token = generate_registration_access_token()
      client_id = generate_client_id()

      public_client? = validated_params["token_endpoint_auth_method"] == "none"

      # NOTE: we store registration token in metadata since Boruta doesn't have a dedicated field
      client_params =
        %{
          id: client_id,
          redirect_uris: validated_params["redirect_uris"],
          authorized_scopes:
            scopes_maps(registrable_scopes(validated_params["scope"], non_admin_scopes())),
          supported_grant_types: validated_params["grant_types"] || ["authorization_code"],
          name: validated_params["client_name"] || "Dynamically Registered Client",
          confidential: !public_client?,
          pkce: public_client?,
          metadata: %{"registration_access_token" => registration_access_token}
        }
        |> debug("create params for dynamic client")

      case new(client_params) do
        {:ok, client} ->
          client_response =
            %{
              "client_id" => client.id,
              "registration_access_token" => registration_access_token,
              "registration_client_uri" =>
                "#{Bonfire.Common.URIs.base_url()}/openid/register/#{client.id}",
              "client_name" => client.name,
              "redirect_uris" => client.redirect_uris,
              "grant_types" => client.supported_grant_types,
              "response_types" => validated_params["response_types"] || ["code"],
              "scope" =>
                Enum.join(
                  client.authorized_scopes |> Enum.map(& &1.name) || default_scopes(),
                  " "
                )
            }
            |> then(fn resp ->
              # RFC 7591: MUST NOT issue client_secret to public clients
              if public_client?,
                do: Map.put(resp, "token_endpoint_auth_method", "none"),
                else:
                  Map.merge(resp, %{
                    "token_endpoint_auth_method" => "client_secret_post",
                    "client_secret" => client.secret,
                    # 0 means the secret does not expire
                    "client_secret_expires_at" => 0
                  })
            end)

          {:ok, client_response}

        error ->
          error
      end
    end
  end

  # Update this function to check metadata
  def get_client_by_registration_token(client_id, registration_token) do
    case get_by_id(client_id) do
      nil ->
        {:error, :not_found}

      # Check metadata for the registration token
      %{metadata: %{"registration_access_token" => ^registration_token}} = client ->
        {:ok, client}

      client ->
        # Debug what we actually have
        debug(client.metadata, "client metadata")
        debug(registration_token, "looking for token")
        {:error, :invalid_token}
    end
  end

  def get_client_configuration(client_id, registration_token) do
    case get_client_by_registration_token(client_id, registration_token)
         |> repo().maybe_preload(:authorized_scopes) do
      {:ok, client} ->
        client_config = %{
          "client_id" => client.id,
          "client_secret" => client.secret,
          "client_secret_expires_at" => 0,
          "client_name" => client.name,
          "redirect_uris" => client.redirect_uris,
          "grant_types" => client.supported_grant_types || ["authorization_code"],
          "response_types" => convert_grant_types_to_response_types(client.supported_grant_types),
          "scope" => Enum.join(client.authorized_scopes |> Enum.map(& &1.name) || [], " "),
          "token_endpoint_auth_method" =>
            if(client.confidential, do: "client_secret_post", else: "none")
        }

        {:ok, client_config}

      error ->
        error
    end
  end

  # Also update the client configuration update to preserve the registration token
  def update_client_configuration(client_id, registration_token, params) do
    with {:ok, client} <- get_client_by_registration_token(client_id, registration_token),
         converted_params = convert_oidc_to_internal_params(params) do
      # Preserve the registration token in metadata when updating
      updated_metadata =
        Map.merge(client.metadata, %{"registration_access_token" => registration_token})

      converted_params = Map.put(converted_params, :metadata, updated_metadata)

      case update_client(client, converted_params) do
        {:ok, updated_client} ->
          client_config = %{
            "client_id" => updated_client.id,
            "client_secret" => updated_client.secret,
            "client_secret_expires_at" => 0,
            "client_name" => updated_client.name,
            "redirect_uris" => updated_client.redirect_uris,
            "grant_types" => updated_client.supported_grant_types || ["authorization_code"],
            "response_types" =>
              convert_grant_types_to_response_types(updated_client.supported_grant_types),
            "scope" =>
              Enum.join(updated_client.authorized_scopes |> Enum.map(& &1.name) || [], " "),
            "token_endpoint_auth_method" =>
              if(updated_client.confidential, do: "client_secret_post", else: "none")
          }

          {:ok, client_config}

        error ->
          error
      end
    end
  end

  # TODO: delete this older copy, it can never run because the clause above matches the same arguments, and that one does all this does plus keeping the registration token and returning `client_secret_expires_at`
  # def update_client_configuration(client_id, registration_token, params) do
  #   with {:ok, client} <- get_client_by_registration_token(client_id, registration_token),
  #        converted_params = convert_oidc_to_internal_params(params),
  #        {:ok, updated_client} <- update_client(client, converted_params) do
  #     # Return updated client config in OpenID Connect format
  #     client_config = %{
  #       "client_id" => updated_client.id,
  #       "client_secret" => updated_client.secret,
  #       "client_name" => updated_client.name,
  #       "redirect_uris" => updated_client.redirect_uris,
  #       "grant_types" => updated_client.supported_grant_types || ["authorization_code"],
  #       "response_types" =>
  #         convert_grant_types_to_response_types(updated_client.supported_grant_types),
  #       "scope" => Enum.join(updated_client.authorized_scopes |> Enum.map(& &1.name) || [], " "),
  #       "token_endpoint_auth_method" =>
  #         if(updated_client.confidential, do: "client_secret_post", else: "none")
  #     }
  #
  #     {:ok, client_config}
  #   end
  # end

  def delete_client(client_id, registration_token) do
    case get_client_by_registration_token(client_id, registration_token) do
      {:ok, client} ->
        case repo().delete(client) do
          {:ok, _} -> :ok
          {:error, changeset} -> {:error, changeset}
        end

      error ->
        error
    end
  end

  # Helper functions
  defp convert_grant_types_to_response_types(grant_types) when is_list(grant_types) do
    grant_types
    |> Enum.flat_map(fn
      "authorization_code" -> ["code"]
      "implicit" -> ["token", "id_token", "id_token token"]
      _ -> []
    end)
    |> Enum.uniq()
  end

  defp convert_grant_types_to_response_types(_), do: ["code"]

  defp convert_oidc_to_internal_params(params) do
    converted = %{}

    converted =
      if params["client_name"],
        do: Map.put(converted, :name, params["client_name"]),
        else: converted

    converted =
      if params["redirect_uris"],
        do: Map.put(converted, :redirect_uris, params["redirect_uris"]),
        else: converted

    converted =
      if params["scope"],
        do: Map.put(converted, :authorized_scopes, scopes_maps(parse_scopes(params["scope"]))),
        else: converted

    converted
  end

  defp validate_registration_params(params) do
    # Skip redirect_uri validation for device code flow
    debug(params, "validating params")
    grant_type = params["grant_type"]
    application_type = params["application_type"] || "web"

    if grant_type == "urn:ietf:params:oauth:grant-type:device_code" do
      {:ok, params}
    else
      case params["redirect_uris"] do
        uris when is_list(uris) and length(uris) > 0 ->
          # TEMP workaround: Filter out native URIs (custom scheme, no host) to avoid Boruta validation error
          # TODO: Open an issue/PR upstream to allow native redirect URIs per OIDC spec
          filtered_uris =
            Enum.filter(uris, fn uri ->
              case URI.parse(uri) do
                %URI{scheme: _, host: nil} ->
                  false

                %URI{scheme: nil, host: _} ->
                  false

                _ ->
                  true
              end
            end)

          if Enum.all?(filtered_uris, &valid_redirect_uri?(&1, application_type)) and
               length(filtered_uris) > 0 do
            # Pass only filtered URIs to params
            {:ok, Map.put(params, "redirect_uris", filtered_uris)}
          else
            {:error, :invalid_redirect_uri}
          end

        _ ->
          {:error, :invalid_redirect_uri}
      end
    end
  end

  # Accepts http/https for web apps, and custom schemes for native apps (e.g., edu.kit.data.oidc-agent:/redirect)
  defp valid_redirect_uri?(uri, application_type) when is_binary(uri) do
    case URI.parse(uri) do
      %URI{scheme: scheme, host: host, path: path} ->
        cond do
          application_type == "web" and scheme in ["http", "https"] and is_binary(host) ->
            true

          # application_type == "native" and scheme not in ["http", "https"] and (is_binary(host) or is_binary(path)) ->
          #   true
          scheme not in ["http", "https"] and (is_binary(host) or is_binary(path)) ->
            # Accept custom schemes for native apps even if application_type is not set
            true

          true ->
            false
        end

      _ ->
        false
    end
  end

  defp valid_redirect_uri?(_, _), do: false

  defp generate_client_id do
    SecureRandom.uuid()
  end

  defp generate_registration_access_token do
    :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
  end

  defp parse_scopes(scope_string) when is_binary(scope_string) do
    String.split(scope_string, " ", trim: true)
  end

  defp parse_scopes(_), do: nil

  # workaround for Boruta: If client_id is not a UUID, hash and encode as UUID, and store original.
  def maybe_transform_client_id(params) when is_map(params) do
    case Map.get(params, "client_id") do
      nil ->
        params

      client_id ->
        if uuid?(client_id) do
          params
        else
          params
          |> Map.put("original_client_id", client_id)
          |> Map.put("client_id", hash_to_uuid(client_id))
        end
    end
  end

  @doc """
  Returns true if the given string is a UUID.

      iex> Bonfire.OpenID.Provider.ClientApps.uuid?("b0f15e02-b0f1-b0f1-b0f1-b0f15eb0f15e")
      true
      iex> Bonfire.OpenID.Provider.ClientApps.uuid?("https://foo.bar")
      false
  """
  def uuid?(
        <<a::binary-size(8), "-", b::binary-size(4), "-", c::binary-size(4), "-",
          d::binary-size(4), "-", e::binary-size(12)>>
      ) do
    Enum.all?([a, b, c, d, e], &String.match?(&1, ~r/^[0-9a-fA-F]+$/))
  end

  def uuid?(_), do: false

  @doc """
  Hashes a string and encodes it as a UUID.

      iex> uuid = Bonfire.OpenID.Provider.ClientApps.hash_to_uuid("https://foo.bar")
      iex> Bonfire.OpenID.Provider.ClientApps.uuid?(uuid)
      true
  """
  def hash_to_uuid(str) do
    <<a::binary-size(16), _::binary>> = :crypto.hash(:sha256, str)
    <<d1::32, d2::16, d3::16, d4::16, d5::48>> = a

    :io_lib.format("~8.16.0b-~4.16.0b-~4.16.0b-~4.16.0b-~12.16.0b", [d1, d2, d3, d4, d5])
    |> IO.iodata_to_binary()
  end
end
