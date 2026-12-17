///|
/// A public RSA key registered for `private_key_jwt`. Only the public numbers are
/// stored; the client keeps the private key.
#derive(Eq, Debug)
pub(all) struct Jwk {
  kid : String
  n : String
  e : String
}

///|
/// Client registration. `auth_method` is `none`, `client_secret_basic`,
/// `client_secret_post`, `client_secret_jwt`, `private_key_jwt` or
/// `tls_client_auth`; the credential fields must match that choice. `jwt_secret`
/// is a shared HS256 key, not the PBKDF2 client secret, and the configuration
/// file carrying it must be protected like any other client secret.
#derive(Eq, Debug)
pub(all) struct Client {
  client_id : String
  redirect_uris : Array[String]
  scopes : Array[String]
  /// OIDC Core 3.1.2.1: the `response_type` values this client may request,
  /// as a subset of the deployment's configured set (upstream client metadata
  /// `response_types`). Empty means the configured set itself, which is
  /// upstream's default for a client that does not name its own.
  response_types : Array[String]
  /// OIDC Core 8: `public` (the default) or `pairwise`. A pairwise client
  /// receives a sector-derived subject identifier (upstream client metadata
  /// `subject_type`).
  subject_type : String
  /// The sector identifier document the client registered, if any (upstream
  /// client metadata `sector_identifier_uri`).
  sector_identifier_uri : String?
  /// The sector identifier host derived from the URI or redirect/jwks host
  /// (upstream `Client#sectorIdentifier`); computed by provider validation.
  sector_identifier : String?
  auth_method : String
  secret_hash : String?
  jwt_secret : String?
  jwks : Array[Jwk]
  tls_client_subject : String?
  backchannel_logout_uri : String?
  /// CIBA §10: where this client wants to be told that a backchannel request
  /// finished (ping and push delivery modes).
  client_notification_endpoint : String?
  post_logout_redirect_uris : Array[String]
  id_token_encrypted_response_alg : String?
  id_token_encrypted_response_enc : String?
  /// When set, this client's introspection answers are signed JWTs (upstream's
  /// `features.jwtIntrospection`).
  introspection_signed_response_alg : String?
  /// OIDC Core 5.3.2: signed (and optionally encrypted) UserInfo responses.
  userinfo_signed_response_alg : String?
  userinfo_encrypted_response_alg : String?
  userinfo_encrypted_response_enc : String?
  introspection_encrypted_response_alg : String?
  introspection_encrypted_response_enc : String?
  /// Deployment-defined client metadata listed in `ExtraClientMetadata.properties`,
  /// kept verbatim (upstream `extraClientMetadata`).
  extra_metadata : Map[String, Json]
}

///|
/// One credential this deployment can issue (OID4VCI 1.0). The wallet names `id`
/// at the credential endpoint; the token that gets it is granted `scope`.
pub(all) struct CredentialConfiguration {
  /// `credential_configuration_id` the wallet asks for.
  id : String
  /// `vct` of the issued JWT-VC.
  vct : String
  /// The OAuth scope that grants access to this credential.
  scope : String
  /// Account scopes whose claims go into `credentialSubject`.
  claims : Array[String]
  /// Claims that are only selectively disclosable (SD-JWT): their values move
  /// into salted disclosures and only their digests stay in the credential.
  selective : Array[String]
  /// ISO/IEC 18013-5 document type such as `org.iso.18013.5.1.mDL`. A non-empty
  /// value makes this configuration issue an `mso_mdoc` credential instead of a
  /// JWT-VC or SD-JWT, and its namespace is the document type without its last
  /// component.
  doc_type : String
}

///|
/// Validated provider configuration. Inputs are copied to prevent later mutation.
pub struct Provider {
  priv issuer : String
  priv clients : Map[String, Client]
  priv dynamic_clients : Store
  priv trust_proxy_client_cert : Bool
  priv certificate_bound_access_tokens : Bool
  priv require_dpop_nonce : Bool
  priv session_bound_tokens : Bool
  priv fapi : Bool
  priv request_object_encryption : Bool
  priv ciba_delivery_modes : Array[String]
  priv credentials : Array[CredentialConfiguration]
  priv resources : Array[String]
  /// Rules a dynamic registration has to pass before the client is stored.
  priv registration_rules : Array[RegistrationRule]
  /// RFC 7636 / RFC 9700 2.1.1: when a deployment wants a different PKCE policy it
  /// supplies one; the default requires PKCE for public clients and for FAPI.
  priv pkce_required : ((Client) -> Bool)?
  /// Artifact lifetimes (upstream `configuration.ttl`), with upstream defaults.
  priv ttl : Ttl
  /// Refresh token rotation policy (upstream `configuration.rotateRefreshToken`).
  /// None applies the upstream default policy; a deployment may replace it.
  priv rotate_refresh_token : ((RefreshTokenFacts) -> Bool)?
  /// Endpoint paths (upstream `configuration.routes`), with upstream defaults.
  priv routes : Routes
  /// Feature switches (upstream `configuration.features`).
  priv features : Features
  /// Supported authentication context class references (upstream `acrValues`).
  priv acr_values : Array[String]
  /// Supported `response_type` values (upstream `configuration.responseTypes`),
  /// in canonical form. The default is upstream's four: `code id_token`,
  /// `code`, `id_token` and `none` — response types that issue an access token
  /// from the authorization endpoint are opt-in, as RFC 9700 recommends.
  priv response_types : Array[String]
  /// Supported subject identifier types (upstream `configuration.subjectTypes`):
  /// `public`, `pairwise`, or both.
  priv subject_types : Array[String]
  /// Derives pairwise identifiers (upstream `configuration.pairwiseIdentifier`).
  /// Required whenever a client uses `subject_type: pairwise`.
  priv pairwise_identifier : PairwiseIdentifier?
  /// Extra discovery members supplied by the deployment (upstream `discovery`).
  priv discovery : Map[String, Json]
  /// Upstream default true: a client with one registered redirect URI may omit
  /// `redirect_uri` from an authorization request.
  priv allow_omitting_single_registered_redirect_uri : Bool
  /// Upstream default false: ignore access tokens supplied in a URI query.
  priv accept_query_param_access_tokens : Bool
  /// Upstream default true: claims requested through `scope` belong to UserInfo
  /// unless the response is a front-channel `id_token` or UserInfo is unavailable.
  priv conform_id_token_claims : Bool
  priv assertion_replays : Map[String, Int64]
  /// Protocol event listeners (upstream `provider.on(event, listener)`).
  priv listeners : Map[String, Array[EventListener]]
  /// Cookie names and attributes (upstream `configuration.cookies`).
  priv cookies : Cookies
  /// Upstream `configuration.enableHttpPostMethods`: mount POST on the
  /// authorization and end-session endpoints. Off by default, and only valid
  /// when the long cookie is SameSite=None.
  priv enable_http_post_methods : Bool
  /// Deployment-defined client metadata properties and their validator (upstream
  /// `configuration.extraClientMetadata`).
  priv extra_client_metadata : ExtraClientMetadata
}

///|
/// Configuration problems are distinct from errors in an authorization request.
#derive(Eq, Debug)
pub(all) enum ConfigError {
  InvalidIssuer
  InvalidClient(String)
  DuplicateClient(String)
  InvalidAccount(String)
  InvalidConfig(String)
  /// The deployment's extraClientMetadata validator refused a client.
  InvalidClientMetadata(String)
}

///|
pub fn ConfigError::message(self : ConfigError) -> String {
  match self {
    InvalidIssuer =>
      "Issuer must be a supported HTTPS origin (or explicit development loopback)"
    InvalidClient(id) => "Invalid client configuration: " + id
    DuplicateClient(id) => "Duplicate client_id: " + id
    InvalidAccount(reason) => "Invalid account configuration: " + reason
    InvalidConfig(reason) => "Invalid configuration: " + reason
    InvalidClientMetadata(reason) => "Invalid client metadata: " + reason
  }
}

///|
/// M0 deliberately supports origin-only issuers. HTTP is restricted to explicit
/// loopback hosts and requires allow_loopback_http=true; HTTPS is the default.
pub fn Provider::new(
  issuer : String,
  clients : Array[Client],
  allow_loopback_http~ : Bool = false,
  trust_proxy_client_cert~ : Bool = false,
  certificate_bound_access_tokens~ : Bool = false,
  require_dpop_nonce~ : Bool = false,
  session_bound_tokens~ : Bool = false,
  fapi~ : Bool = false,
  request_object_encryption~ : Bool = false,
  ciba_delivery_modes~ : Array[String] = ["poll"],
  credentials~ : Array[CredentialConfiguration] = [],
  resources~ : Array[String] = [],
  registration_rules~ : Array[RegistrationRule] = [],
  pkce_required~ : ((Client) -> Bool)? = None,
  ttl~ : Ttl = Ttl::default(),
  rotate_refresh_token~ : ((RefreshTokenFacts) -> Bool)? = None,
  routes~ : Routes = Routes::default(),
  features~ : Features = Features::default(),
  acr_values~ : Array[String] = [],
  response_types~ : Array[String] = [
    "code id_token", "code", "id_token", "none",
  ],
  subject_types~ : Array[String] = ["public"],
  pairwise_identifier~ : PairwiseIdentifier? = None,
  discovery~ : Map[String, Json] = Map([]),
  allow_omitting_single_registered_redirect_uri~ : Bool = true,
  accept_query_param_access_tokens~ : Bool = false,
  conform_id_token_claims~ : Bool = true,
  cookies~ : Cookies = Cookies::default(),
  enable_http_post_methods~ : Bool = false,
  extra_client_metadata~ : ExtraClientMetadata = ExtraClientMetadata::default(),
) -> Result[Provider, ConfigError] {
  guard valid_origin(issuer, allow_loopback_http~) else {
    return Err(InvalidIssuer)
  }
  // RFC 8707: a resource indicator must be an absolute URI and is only accepted
  // when this deployment is willing to mint an audience for it.
  for resource in resources {
    guard valid_resource_uri(resource) else {
      return Err(InvalidConfig("Invalid resource indicator: " + resource))
    }
  }
  guard acr_values.all(value => !value.is_empty()) else {
    return Err(InvalidConfig("acr_values must contain non-empty strings"))
  }
  // Upstream configuration.js#checkSubjectTypes: at least one identifier type,
  // and only the two OIDC Core 8 types this profile implements.
  guard !subject_types.is_empty() else {
    return Err(InvalidConfig("subjectTypes must not be empty"))
  }
  let normalized_subject_types : Array[String] = []
  for subject_type in subject_types {
    guard subject_type == "public" || subject_type == "pairwise" else {
      return Err(
        InvalidConfig("only public and pairwise subjectTypes are supported"),
      )
    }
    if !normalized_subject_types.contains(subject_type) {
      normalized_subject_types.push(subject_type)
    }
  }
  guard extra_client_metadata.properties.all(property => !property.is_empty()) else {
    return Err(
      InvalidConfig("extraClientMetadata.properties must be non-empty strings"),
    )
  }
  // Upstream configuration.js#checkResponseTypes: every configured value must be
  // a response type this profile can serve, and is stored in canonical form so
  // the same set compares equal however the request ordered its parts.
  let configured_response_types = match
    canonical_response_types(response_types) {
    Ok(values) => values
    Err(reason) => return Err(InvalidConfig(reason))
  }
  guard cookies.is_valid() else {
    return Err(
      InvalidConfig(
        "cookies names must be tokens and sameSite must be lax, strict or none",
      ),
    )
  }
  // Upstream configuration.js#checkPostMethods: a cross-site POST cookie only
  // travels when the browser is told SameSite=None.
  guard !enable_http_post_methods || cookies.long().same_site() == "none" else {
    return Err(
      InvalidConfig(
        "HTTP POST Method support requires that cookies.long.sameSite is set to none",
      ),
    )
  }
  // Binding a token to a certificate header only means something when that
  // header comes from a proxy this deployment explicitly trusts.
  guard !certificate_bound_access_tokens || trust_proxy_client_cert else {
    return Err(
      InvalidConfig(
        "certificate_bound_access_tokens requires trust_proxy_client_cert",
      ),
    )
  }
  guard !ciba_delivery_modes.is_empty() &&
    ciba_delivery_modes.all(mode => {
      mode == "poll" || mode == "ping" || mode == "push"
    }) else {
    return Err(InvalidConfig("ciba_delivery_modes accepts poll, ping and push"))
  }
  // OID4VCI: every credential needs a unique id, a type name and the scope that
  // grants it.
  let credential_ids : Array[String] = []
  for credential in credentials {
    // A credential has to name what it issues: a `vct` for JWT-VC/SD-JWT, a
    // document type for mdoc. The two shapes are exclusive.
    let named = !credential.vct.is_empty() || !credential.doc_type.is_empty()
    guard !credential.id.is_empty() &&
      named &&
      !(credential.vct.is_empty() == credential.doc_type.is_empty()) &&
      !credential.scope.is_empty() &&
      (credential.doc_type.is_empty() || credential.selective.is_empty()) &&
      !credential_ids.contains(credential.id) else {
      return Err(InvalidConfig("Invalid or duplicate credential configuration"))
    }
    credential_ids.push(credential.id)
  }
  let registry : Map[String, Client] = Map([])
  for client in clients {
    guard !client.client_id.is_empty() &&
      !client.redirect_uris.is_empty() &&
      client.redirect_uris.all(uri => valid_redirect_uri(uri)) &&
      client.scopes.contains("openid") &&
      client.scopes.all(scope => valid_scope_token(scope)) else {
      return Err(InvalidClient(client.client_id))
    }
    guard !registry.contains(client.client_id) else {
      return Err(DuplicateClient(client.client_id))
    }
    // A client may only request response types the deployment configured.
    let client_response_types = match
      restrict_client_response_types(client, configured_response_types) {
      Ok(values) => values
      Err(_) => return Err(InvalidClient(client.client_id))
    }
    guard normalized_subject_types.contains(client.subject_type) else {
      return Err(InvalidClient(client.client_id))
    }
    match client.sector_identifier_uri {
      Some(uri) =>
        if !valid_sector_identifier_uri(uri) {
          return Err(InvalidClient(client.client_id))
        }
      None => ()
    }
    // Upstream helpers/sector_identifier.js: every client (pairwise or not)
    // with a sector_identifier_uri has a sector host; a pairwise client without
    // one derives it from its first redirect URI (or jwks_uri for backend-only
    // grants), and cannot be configured when no sector can be determined.
    let sector_identifier = match
      determine_sector_identifier(
        client.subject_type,
        client.sector_identifier_uri,
        client.redirect_uris,
        client_response_types,
        [],
        None,
      ) {
      Ok(value) => value
      Err(_) => return Err(InvalidClient(client.client_id))
    }
    if client.subject_type == "pairwise" {
      guard pairwise_identifier is Some(_) else {
        return Err(
          InvalidConfig(
            "pairwise clients require a pairwise_identifier implementation",
          ),
        )
      }
      // Upstream client_schema.js: multiple redirect hosts require an explicit
      // sector identifier document.
      if !client_response_types.is_empty() &&
        distinct_redirect_hosts(client.redirect_uris) > 1 &&
        client.sector_identifier_uri is None {
        return Err(InvalidClient(client.client_id))
      }
      guard sector_identifier is Some(_) else {
        return Err(InvalidClient(client.client_id))
      }
    }
    // Upstream extraClientMetadata: a configured client's custom properties go
    // through the deployment's validator as well, and any property the
    // deployment did not list is dropped.
    let extra_metadata = match
      resolve_extra_client_metadata(
        extra_client_metadata,
        ClientMetadataSource::Configured,
        client_metadata_fields(client),
      ) {
      Ok((_, extras)) => extras
      Err(reason) =>
        return Err(InvalidClientMetadata(client.client_id + ": " + reason))
    }
    guard valid_client_auth(client) else {
      return Err(InvalidClient(client.client_id))
    }
    // Registered public keys are key material (encryption, request objects),
    // not a credential, so they are checked here for every method.
    guard client.jwks.all(valid_jwk) else {
      return Err(InvalidClient(client.client_id))
    }
    // OIDC Core 5.2: an encrypted ID Token needs a key to encrypt to and an
    // algorithm this build implements.
    guard valid_id_token_encryption(client) else {
      return Err(InvalidClient(client.client_id))
    }
    // RFC 7662 §2.1: a client asking for a signed introspection answer must
    // name an algorithm this deployment signs with.
    guard valid_introspection_signing(client) else {
      return Err(InvalidClient(client.client_id))
    }
    // OIDC Core 5.3.2: a signed/encrypted UserInfo response needs an algorithm
    // and, when encrypted, the client's public key.
    guard valid_userinfo_response(client) else {
      return Err(InvalidClient(client.client_id))
    }
    // A FAPI deployment refuses symmetric or absent client authentication outright.
    guard !fapi || fapi_client_auth(client.auth_method) else {
      return Err(InvalidClient(client.client_id))
    }
    // A certificate method without an explicitly trusted proxy header can never
    // authenticate, so refuse it at configuration time instead of at runtime.
    guard client.auth_method != client_auth_tls || trust_proxy_client_cert else {
      return Err(InvalidClient(client.client_id))
    }
    guard client.post_logout_redirect_uris.all(uri => valid_redirect_uri(uri)) &&
      (match client.backchannel_logout_uri {
        Some(uri) => valid_redirect_uri(uri)
        None => true
      }) else {
      return Err(InvalidClient(client.client_id))
    }
    registry[client.client_id] = {
      client_id: client.client_id,
      redirect_uris: client.redirect_uris.copy(),
      scopes: client.scopes.copy(),
      response_types: client_response_types,
      subject_type: client.subject_type,
      sector_identifier_uri: client.sector_identifier_uri,
      sector_identifier,
      auth_method: client.auth_method,
      secret_hash: client.secret_hash,
      jwt_secret: client.jwt_secret,
      jwks: client.jwks.copy(),
      tls_client_subject: client.tls_client_subject,
      backchannel_logout_uri: client.backchannel_logout_uri,
      client_notification_endpoint: client.client_notification_endpoint,
      post_logout_redirect_uris: client.post_logout_redirect_uris.copy(),
      id_token_encrypted_response_alg: client.id_token_encrypted_response_alg,
      introspection_signed_response_alg: client.introspection_signed_response_alg,
      id_token_encrypted_response_enc: client.id_token_encrypted_response_enc,
      userinfo_signed_response_alg: client.userinfo_signed_response_alg,
      userinfo_encrypted_response_alg: client.userinfo_encrypted_response_alg,
      userinfo_encrypted_response_enc: client.userinfo_encrypted_response_enc,
      introspection_encrypted_response_alg: client.introspection_encrypted_response_alg,
      introspection_encrypted_response_enc: client.introspection_encrypted_response_enc,
      extra_metadata,
    }
  }
  Ok({
    issuer,
    clients: registry,
    dynamic_clients: memory_store(),
    trust_proxy_client_cert,
    certificate_bound_access_tokens,
    require_dpop_nonce,
    session_bound_tokens,
    fapi,
    request_object_encryption,
    ciba_delivery_modes: ciba_delivery_modes.copy(),
    credentials: credentials.copy(),
    resources: resources.copy(),
    registration_rules: registration_rules.copy(),
    pkce_required,
    ttl,
    rotate_refresh_token,
    routes,
    features,
    acr_values: acr_values.copy(),
    response_types: configured_response_types,
    subject_types: normalized_subject_types,
    pairwise_identifier,
    discovery,
    allow_omitting_single_registered_redirect_uri,
    accept_query_param_access_tokens,
    conform_id_token_claims,
    assertion_replays: Map([]),
    listeners: Map([]),
    cookies,
    enable_http_post_methods,
    extra_client_metadata: {
      properties: extra_client_metadata.properties.copy(),
      validator: extra_client_metadata.validator,
    },
  })
}

///|
/// The endpoint paths this deployment serves.
pub fn Provider::routes(self : Provider) -> Routes {
  self.routes
}

///|
/// The path of one named endpoint (upstream `pathFor`). Interaction routes need
/// a `uid`; an unknown name or missing uid returns None rather than guessing.
pub fn Provider::path_for(
  self : Provider,
  name : String,
  uid~ : String? = None,
) -> String? {
  let routes = self.routes
  match name {
    "authorization" | "authorize" => Some(routes.authorization())
    "token" => Some(routes.token())
    "userinfo" => Some(routes.userinfo())
    "jwks" => Some(routes.jwks())
    "registration" => Some(routes.registration())
    "revocation" | "token_revocation" => Some(routes.revocation())
    "introspection" | "token_introspection" => Some(routes.introspection())
    "end_session" => Some(routes.end_session())
    "end_session_confirm" => Some(routes.end_session() + "/confirm")
    "end_session_success" => Some(routes.end_session() + "/success")
    "device_authorization" => Some(routes.device_authorization())
    "code_verification" | "device_resume" => Some(routes.code_verification())
    "backchannel_authentication" => Some(routes.backchannel_authentication())
    "pushed_authorization_request" =>
      Some(routes.pushed_authorization_request())
    "credential" => Some(routes.credential())
    "challenge" => Some(routes.challenge())
    "interaction" | "submit" =>
      match uid {
        Some(uid) if !uid.is_empty() => Some("/interaction/" + uid)
        _ => None
      }
    "abort" =>
      match uid {
        Some(uid) if !uid.is_empty() => Some("/interaction/" + uid + "/abort")
        _ => None
      }
    _ => None
  }
}

///|
/// The absolute URL of one named endpoint (upstream `urlFor`).
pub fn Provider::url_for(
  self : Provider,
  name : String,
  uid~ : String? = None,
) -> String? {
  match self.path_for(name, uid~) {
    Some(path) => Some(self.issuer + path)
    None => None
  }
}

///|
/// The features this deployment has turned on.
pub fn Provider::features(self : Provider) -> Features {
  self.features
}

///|
/// The artifact lifetimes this deployment applies.
pub fn Provider::ttl(self : Provider) -> Ttl {
  self.ttl
}

///|
/// Whether a client with exactly one registered redirect URI may omit
/// `redirect_uri` from an authorization request (upstream default true).
pub fn Provider::allow_omitting_single_registered_redirect_uri(
  self : Provider,
) -> Bool {
  self.allow_omitting_single_registered_redirect_uri
}

///|
/// Whether an access token supplied in a URI query parameter is honoured
/// (upstream default false).
pub fn Provider::accept_query_param_access_tokens(self : Provider) -> Bool {
  self.accept_query_param_access_tokens
}

///|
/// Whether the ID Token keeps scope-requested claims out of the response when
/// UserInfo can serve them (upstream default true).
pub fn Provider::conform_id_token_claims(self : Provider) -> Bool {
  self.conform_id_token_claims
}

///|
/// The supported authentication context class references (upstream
/// `acrValues`).
pub fn Provider::acr_values(self : Provider) -> Array[String] {
  self.acr_values.copy()
}

///|
/// RFC 7636 with RFC 9700 §2.1.1: PKCE protects public clients in particular, so the
/// default policy requires it for them and for FAPI deployments, while a confidential
/// client may skip it. A deployment can replace the whole policy.
pub fn Provider::requires_pkce(self : Provider, client : Client) -> Bool {
  match self.pkce_required {
    Some(policy) => policy(client)
    None => client.auth_method == client_auth_none || self.fapi
  }
}

///|
/// Upstream `rotateRefreshToken`: whether presenting a refresh token rotates it
/// (and spends the presented one). Without a configured callback the upstream
/// default policy decides: public, sender-unconstrained tokens rotate on every
/// use, other chains rotate once a token is 70% through its lifetime and stop
/// after a year.
pub fn Provider::rotate_refresh_token(
  self : Provider,
  facts : RefreshTokenFacts,
) -> Bool {
  match self.rotate_refresh_token {
    Some(policy) => policy(facts)
    None => default_rotate_refresh_token(facts)
  }
}

///|
/// Whether this deployment accepts a resource indicator (RFC 8707). Tokens are
/// only minted for audiences the operator listed.
pub fn Provider::accepts_resource(self : Provider, resource : String) -> Bool {
  self.resources.contains(resource)
}

///|
/// Whether DPoP proofs must carry the current `DPoP-Nonce` (RFC 9449 §8).
pub fn Provider::require_dpop_nonce(self : Provider) -> Bool {
  self.require_dpop_nonce
}

///|
/// Whether issued tokens are bound to the presented client certificate
/// (RFC 8705 §3.1) when the host forwards one.
pub fn Provider::cert_bound_tokens(self : Provider) -> Bool {
  self.certificate_bound_access_tokens
}

///|
pub fn Provider::issuer(self : Provider) -> String {
  self.issuer
}

///|
/// Discovery metadata generated from the configuration this build actually
/// supports. Endpoints and grants appear only when the running server implements
/// them, so this document cannot advertise capabilities that are not wired yet.
pub fn Provider::metadata(self : Provider) -> Json {
  let scopes : Array[String] = []
  for client in self.all_clients() {
    for scope in client.scopes {
      if !scopes.contains(scope) {
        scopes.push(scope)
      }
    }
  }
  scopes.sort()
  let methods = self.client_auth_methods()
  let routes = self.routes
  let features = self.features
  let response_modes : Array[String] = ["form_post", "fragment", "query"]
  if features.web_message_response_mode() {
    response_modes.push("web_message")
  }
  response_modes.push("jwt")
  response_modes.push("query.jwt")
  response_modes.push("fragment.jwt")
  response_modes.push("form_post.jwt")
  if features.web_message_response_mode() {
    response_modes.push("web_message.jwt")
  }
  let fields : Map[String, Json] = {
    "issuer": self.issuer,
    "authorization_endpoint": self.issuer + routes.authorization(),
    "claims_parameter_supported": true,
    "authorization_response_iss_parameter_supported": true,
    "request_parameter_supported": true,
    "request_uri_parameter_supported": false,
    "request_object_signing_alg_values_supported": ["RS256", "HS256"],
    "token_endpoint": self.issuer + routes.token(),
    "jwks_uri": self.issuer + routes.jwks(),
    "response_types_supported": Json::array(
      self.response_types.map(Json::string),
    ),
    "response_modes_supported": response_modes,
    "authorization_signing_alg_values_supported": ["RS256"],
    "subject_types_supported": self.subject_types,
    "id_token_signing_alg_values_supported": ["RS256"],
    "id_token_encryption_alg_values_supported": ["RSA-OAEP", "RSA-OAEP-256"],
    "id_token_encryption_enc_values_supported": id_token_encryption_enc_values(),
    "dpop_signing_alg_values_supported": ["ES256", "RS256", "PS256"],
    "token_endpoint_auth_methods_supported": methods,
    "code_challenge_methods_supported": ["S256"],
    // OIDC Session Management 1.0: the RP embeds this in a hidden iframe.
    "check_session_iframe": self.issuer + "/session/check",
    "scopes_supported": scopes,
    "claims_supported": [
      "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "email", "email_verified",
    ],
  }
  if !self.acr_values.is_empty() {
    fields["acr_values_supported"] = Json::array(
      self.acr_values.map(Json::string),
    )
  }
  // Discovery only describes capabilities this deployment actually serves: a disabled
  // feature takes its endpoint (and the grant types that depend on it) out of the
  // document, exactly as if it were not mounted.
  // Upstream configuration.js#collectGrantTypes derives the advertised grants
  // from the configured response types: `implicit` exists only when one of them
  // asks for a front-channel access token, `authorization_code` only when one
  // asks for a code.
  let grants : Array[String] = []
  if self.response_types.any(rt => response_type_requests(rt, "token")) {
    grants.push("implicit")
  }
  if self.response_types.any(rt => response_type_requests(rt, "code")) {
    grants.push("authorization_code")
  }
  grants.push("refresh_token")
  grants.push("client_credentials")
  if features.device_flow() {
    grants.push(grant_type_device_code)
    fields["device_authorization_endpoint"] = Json::string(
      self.issuer + routes.device_authorization(),
    )
  }
  if features.ciba() {
    grants.push(grant_type_ciba)
    fields["backchannel_authentication_endpoint"] = Json::string(
      self.issuer + routes.backchannel_authentication(),
    )
    fields["backchannel_token_delivery_modes_supported"] = Json::array(
      self.ciba_delivery_modes.map(Json::string),
    )
  }
  grants.push(grant_type_token_exchange)
  grants.push(grant_type_pre_authorized_code)
  fields["grant_types_supported"] = Json::array(grants.map(Json::string))
  if features.pushed_authorization_requests() {
    fields["pushed_authorization_request_endpoint"] = Json::string(
      self.issuer + routes.pushed_authorization_request(),
    )
  }
  if features.registration() {
    fields["registration_endpoint"] = Json::string(
      self.issuer + routes.registration(),
    )
  }
  if features.userinfo() {
    fields["userinfo_endpoint"] = Json::string(self.issuer + routes.userinfo())
    if features.jwt_userinfo() {
      fields["userinfo_signing_alg_values_supported"] = Json::array(
        userinfo_signing_alg_values().map(Json::string),
      )
      fields["userinfo_encryption_alg_values_supported"] = Json::array(
        token_encryption_alg_values().map(Json::string),
      )
      fields["userinfo_encryption_enc_values_supported"] = Json::array(
        id_token_encryption_enc_values().map(Json::string),
      )
    }
  }
  if features.revocation() {
    fields["revocation_endpoint"] = Json::string(
      self.issuer + routes.revocation(),
    )
  }
  if features.introspection() {
    fields["introspection_endpoint"] = Json::string(
      self.issuer + routes.introspection(),
    )
    if features.jwt_introspection() {
      // RFC 7662 §2.1: the algorithms a client may name when it wants the answer
      // signed. Publishing them is what makes the registration choice checkable.
      fields["introspection_signing_alg_values_supported"] = Json::array(
        introspection_signing_alg_values().map(Json::string),
      )
      fields["introspection_encryption_alg_values_supported"] = Json::array(
        token_encryption_alg_values().map(Json::string),
      )
      fields["introspection_encryption_enc_values_supported"] = Json::array(
        id_token_encryption_enc_values().map(Json::string),
      )
    }
  }
  if features.rp_initiated_logout() {
    fields["end_session_endpoint"] = Json::string(
      self.issuer + routes.end_session(),
    )
  }
  // Upstream discovery.js publishes both back-channel logout members, and only
  // while the feature is enabled.
  if features.backchannel_logout() {
    fields["backchannel_logout_supported"] = Json::boolean(true)
    fields["backchannel_logout_session_supported"] = Json::boolean(true)
  }
  if self.request_object_encryption {
    // RFC 9101 §5.3: a client may encrypt the request object to this deployment,
    // either with the RSA encryption key or by agreeing a key (RFC 7518 §4.6).
    fields["request_object_encryption_alg_values_supported"] = Json::array([
      Json::string("RSA-OAEP-256"),
      Json::string("ECDH-ES"),
      Json::string("ECDH-ES+A128KW"),
      Json::string("ECDH-ES+A192KW"),
      Json::string("ECDH-ES+A256KW"),
    ])
    fields["request_object_encryption_enc_values_supported"] = Json::array([
      Json::string("A256GCM"),
    ])
  }
  // Upstream configuration.js#checkClientAuthMethods filters
  // enabledJWA.clientAuthSigningAlgValues by the JWT client authentication
  // methods actually in use, and drops the member when none are.
  let client_auth_signing_algs : Array[String] = []
  if methods.contains(client_auth_secret_jwt) {
    client_auth_signing_algs.push("HS256")
  }
  if methods.contains(client_auth_private_key_jwt) {
    client_auth_signing_algs.push("RS256")
  }
  if !client_auth_signing_algs.is_empty() {
    fields["token_endpoint_auth_signing_alg_values_supported"] = Json::array(
      client_auth_signing_algs.map(Json::string),
    )
  }
  // RFC 8705 §3.3: publish the sender constraint only when it is enforced.
  if self.certificate_bound_access_tokens {
    fields["tls_client_certificate_bound_access_tokens"] = Json::boolean(true)
  }
  // Configuration.discovery extends the document with deployment metadata; a
  // standard member derived above is never overridden by it.
  for name, value in self.discovery {
    if !fields.contains(name) {
      fields[name] = value
    }
  }
  Json::object(fields)
}

///|
/// The client registry as configured, for hosts and tests that need to list or
/// re-validate registration.
pub fn Provider::client_ids(self : Provider) -> Array[String] {
  let ids : Array[String] = []
  for id, _ in self.clients {
    ids.push(id)
  }
  for key in (self.dynamic_clients.list)("client") {
    ids.push(key.split(":").collect()[1:].join(":"))
  }
  ids.sort()
  ids
}

///|
/// Look up a registered client, which hosts use to show the requesting
/// application on the consent page.
pub fn Provider::client(self : Provider, client_id : String) -> Client? {
  match self.clients.get(client_id) {
    Some(client) => Some(client)
    None =>
      match (self.dynamic_clients.get)(store_key("client", client_id)) {
        Some(record) => client_restore(record)
        None => None
      }
  }
}

///|
/// Supported client authentication methods. Public clients use `none`;
/// confidential clients use a shared secret (HTTP Basic, form field or HS256
/// assertion), a registered private key (RS256 assertion), or a trusted-proxy
/// client certificate.
pub let client_auth_none : String = "none"

///|
pub let client_auth_basic : String = "client_secret_basic"

///|
pub let client_auth_post : String = "client_secret_post"

///|
/// A client proves its identity with a JWT signed by a shared key (HS256) or by
/// its registered private key (RS256).
pub let client_auth_secret_jwt : String = "client_secret_jwt"

///|
pub let client_auth_private_key_jwt : String = "private_key_jwt"

///|
/// A client authenticates by a client certificate whose subject the deployment's
/// trusted proxy forwards. This method is refused unless the host explicitly
/// enables `trust_proxy_client_cert`.
pub let client_auth_tls : String = "tls_client_auth"

///|
/// The only assertion type this server accepts for client authentication.
pub let client_assertion_type_jwt : String = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

///|
/// FAPI-style tightening: only asymmetric client authentication is accepted, so a
/// deployment cannot be talked into a shared secret or an unauthenticated public
/// client. `tls_client_auth` still needs the trusted-proxy header, which the
/// caller has already checked.
fn fapi_client_auth(auth_method : String) -> Bool {
  auth_method == client_auth_private_key_jwt || auth_method == client_auth_tls
}

///|
/// How a deployment enforces its security profile. `fapi` turns on the rules this
/// engine can decide on its own: asymmetric client authentication, the plain code
/// response type, and sender-constrained access tokens. PAR-only requests and
/// certificate-bound refresh tokens are the *host's* half of the profile and are
/// documented in `docs/CONFORMANCE.md`.
pub fn Provider::fapi(self : Provider) -> Bool {
  self.fapi
}

///|
/// A confidential client must carry exactly the credential record its method
/// uses; a public client must carry none. Anything else is a configuration error
/// rather than a client that silently falls back to no authentication.
fn valid_client_auth(client : Client) -> Bool {
  let has_password_hash = match client.secret_hash {
    Some(hash) => hash.has_prefix("pbkdf2-sha256$")
    None => false
  }
  let has_jwt_secret = match client.jwt_secret {
    Some(key) => !key.is_empty()
    None => false
  }
  let has_tls_subject = match client.tls_client_subject {
    Some(subject) => !subject.is_empty()
    None => false
  }
  match client.auth_method {
    "none" =>
      client.secret_hash is None &&
      client.jwt_secret is None &&
      client.tls_client_subject is None
    "client_secret_basic" | "client_secret_post" =>
      has_password_hash &&
      client.jwt_secret is None &&
      client.tls_client_subject is None
    "client_secret_jwt" =>
      client.secret_hash is None &&
      has_jwt_secret &&
      client.tls_client_subject is None
    "private_key_jwt" =>
      client.secret_hash is None &&
      client.jwt_secret is None &&
      !client.jwks.is_empty() &&
      client.jwks.all(valid_jwk) &&
      client.tls_client_subject is None
    "tls_client_auth" =>
      client.secret_hash is None && client.jwt_secret is None && has_tls_subject
    _ => false
  }
}

///|
/// Authenticate a client at a token, revocation or introspection endpoint. The
/// credential must match the registered method: no credential for `none`, the
/// password (or HS256 key) for secret methods, a verified assertion for JWT
/// methods, and a trusted-proxy subject for `tls_client_auth`. Failures are
/// `invalid_client` so the host can answer 401 per RFC 6749.
pub fn Provider::authenticate_client(
  self : Provider,
  client_id : String,
  secret~ : String? = None,
  assertion~ : String? = None,
  assertion_type~ : String? = None,
  tls_subject~ : String? = None,
  audience~ : String = "",
  now~ : Int64 = 0,
  remember~ : Bool = true,
) -> Result[Client, OAuthError] {
  let client = match self.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  let failed = Err(
    oauth_error("invalid_client", "Client authentication failed"),
  )
  match client.auth_method {
    "none" =>
      match (secret, assertion) {
        (None, None) => Ok(client)
        _ =>
          Err(
            oauth_error(
              "invalid_client", "Public clients must not send a credential",
            ),
          )
      }
    "client_secret_basic" | "client_secret_post" =>
      match (secret, client.secret_hash, assertion) {
        (Some(secret), Some(hash), None) if verify_password(secret, hash) =>
          Ok(client)
        _ => failed
      }
    "client_secret_jwt" | "private_key_jwt" =>
      match (secret, assertion, assertion_type) {
        (None, Some(assertion), Some(assertion_type)) if assertion_type ==
          client_assertion_type_jwt =>
          match
            verify_client_assertion(
              client,
              assertion,
              audience,
              self.issuer,
              now,
            ) {
            Some(claims) =>
              if remember {
                if self.remember_assertion(client_id, claims, now) {
                  Ok(client)
                } else {
                  failed
                }
              } else if self.assertion_replayed(client_id, claims.jti, now) {
                failed
              } else {
                Ok(client)
              }
            None => failed
          }
        _ => failed
      }
    "tls_client_auth" =>
      match (secret, assertion, tls_subject, client.tls_client_subject) {
        (None, None, Some(presented), Some(expected)) if self.trust_proxy_client_cert &&
          presented == expected => Ok(client)
        _ => failed
      }
    _ => failed
  }
}

///|
/// Whether this assertion id was already recorded and has not expired yet.
fn Provider::assertion_replayed(
  self : Provider,
  client_id : String,
  jti : String,
  now : Int64,
) -> Bool {
  match self.assertion_replays.get(client_id + "|" + jti) {
    Some(expires) if expires > now => true
    _ => false
  }
}

///|
/// Record a verified assertion id so it cannot be presented twice. The cache is
/// bounded; an expired replay entry is dropped before the new one is stored.
fn Provider::remember_assertion(
  self : Provider,
  client_id : String,
  claims : AssertionClaims,
  now : Int64,
) -> Bool {
  let key = client_id + "|" + claims.jti
  match self.assertion_replays.get(key) {
    Some(expires) if expires > now => return false
    _ => ()
  }
  if self.assertion_replays.length() >= 1024 {
    for (stored, expires) in self.assertion_replays.to_array() {
      if expires <= now {
        self.assertion_replays.remove(stored)
        self.emit(
          "replay_detection.destroyed",
          Json::object({
            "event": Json::string("replay_detection.destroyed"),
            "iss": Json::string(self.issuer),
            "jti": Json::string(stored),
          }),
        )
      }
    }
    guard self.assertion_replays.length() < 1024 else { return false }
  }
  self.assertion_replays[key] = claims.expires
  self.emit(
    "replay_detection.saved",
    Json::object({
      "event": Json::string("replay_detection.saved"),
      "iss": Json::string(self.issuer),
      "jti": Json::string(key),
    }),
  )
  true
}

///|
/// Whether a registered public key has usable RSA public numbers.
fn valid_jwk(jwk : Jwk) -> Bool {
  guard !jwk.kid.is_empty() && !jwk.n.is_empty() && !jwk.e.is_empty() else {
    return false
  }
  let modulus = decode_b64url(jwk.n) catch { _ => return false }
  let exponent = decode_b64url(jwk.e) catch { _ => return false }
  let key = @rsa.PublicKey::new(modulus, exponent) catch { _ => return false }
  ignore(key)
  true
}

///|
/// The client authentication methods this configuration actually uses.
pub fn Provider::client_auth_methods(self : Provider) -> Array[String] {
  let methods : Array[String] = []
  for client in self.all_clients() {
    if !methods.contains(client.auth_method) {
      methods.push(client.auth_method)
    }
  }
  methods.sort()
  methods
}

///|
fn valid_scope_token(value : String) -> Bool {
  !value.is_empty() &&
  value
  .iter()
  .all(c => {
    let n = c.to_int()
    n == 0x21 || (n >= 0x23 && n <= 0x5b) || (n >= 0x5d && n <= 0x7e)
  })
}

///|
/// Intentionally conservative URL subset: ASCII DNS/IPv4 or IPv6 loopback,
/// optional numeric port, no credentials, escapes, query, fragment or path.
fn valid_origin(value : String, allow_loopback_http~ : Bool) -> Bool {
  let secure = value.has_prefix("https://")
  let prefix = if secure { "https://" } else { "http://" }
  guard value.has_prefix(prefix) else { return false }
  let authority = value[prefix.length():].to_owned()
  guard !authority.is_empty() &&
    authority.iter().all(c => c.to_int() > 32 && c.to_int() < 127) else {
    return false
  }
  let (host, port) = if authority.has_prefix("[::1]") {
    let tail = authority[5:].to_owned()
    if tail.is_empty() {
      ("[::1]", None)
    } else if tail.has_prefix(":") {
      ("[::1]", Some(tail[1:].to_owned()))
    } else {
      return false
    }
  } else {
    match authority.split(":").collect() {
      [host] => (host.to_owned(), None)
      [host, port] => (host.to_owned(), Some(port.to_owned()))
      _ => return false
    }
  }
  guard host == "[::1]" || valid_host(host) else { return false }
  if port is Some(port) {
    guard !port.is_empty() && port.length() <= 5 else { return false }
    let mut number = 0
    for c in port {
      guard c >= '0' && c <= '9' else { return false }
      number = number * 10 + c.to_int() - '0'.to_int()
    }
    guard number > 0 && number <= 65535 else { return false }
  }
  secure ||
  (allow_loopback_http && ["localhost", "127.0.0.1", "[::1]"].contains(host))
}

///|
fn valid_host(host : String) -> Bool {
  !host.is_empty() &&
  host.length() <= 253 &&
  host
  .split(".")
  .all(label => {
    !label.is_empty() &&
    label.length() <= 63 &&
    !label.has_prefix("-") &&
    !label.has_suffix("-") &&
    label
    .iter()
    .all(c => {
      (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') ||
      c == '-'
    })
  })
}

///|
/// This first profile accepts HTTPS and explicit HTTP loopback callbacks only.
/// Exact matching is enforced separately; native custom URI schemes are future work.
fn valid_redirect_uri(uri : String) -> Bool {
  guard !uri.contains("#") &&
    !uri.contains("\\") &&
    uri.iter().all(c => c.to_int() > 32 && c.to_int() < 127) else {
    return false
  }
  let origin = uri.split("?").next().unwrap_or("")
  let parts = origin.split("/").collect()
  guard parts.length() >= 3 else { return false }
  valid_origin(
    parts[0].to_owned() + "//" + parts[2].to_owned(),
    allow_loopback_http=true,
  )
}

///|
/// RFC 8707 §2: a resource indicator is an absolute URI without a fragment. This
/// profile accepts `https` URLs and `urn:` URNs, which is what resource servers
/// in front of an OIDC deployment actually publish.
fn valid_resource_uri(value : String) -> Bool {
  guard !value.is_empty() && !value.contains("#") else { return false }
  guard !value.contains(" ") && !value.contains("\t") else { return false }
  if value.has_prefix("urn:") {
    value.length() > 4
  } else {
    value.has_prefix("https://") && value.length() > 8
  }
}

///|
/// RFC 8707 §2: one request may name more than one resource server. The list is
/// deduplicated in request order, and every entry must be an absolute URI this
/// deployment registered — one unknown entry rejects the whole request rather
/// than quietly minting a narrower token than the client asked for.
fn normalize_resources(
  provider : Provider,
  values : Array[String],
) -> Result[Array[String], OAuthError] {
  for value in values {
    guard valid_resource_uri(value) && provider.accepts_resource(value) else {
      return Err(
        oauth_error(
          "invalid_target", "Unsupported or malformed resource indicator",
        ),
      )
    }
  }
  Ok(unique_resources(values))
}

///|
/// A resource list with duplicates and request order removed, which is the set a
/// grant actually names.
fn unique_resources(values : Array[String]) -> Array[String] {
  let unique : Array[String] = []
  for value in values {
    if !unique.contains(value) {
      unique.push(value)
    }
  }
  unique
}

///|
/// Whether two resource lists name the same set of resource servers, whatever
/// order the requests spelled them in and however often a client repeated one.
fn same_resource_set(a : Array[String], b : Array[String]) -> Bool {
  let left = unique_resources(a)
  let right = unique_resources(b)
  left.length() == right.length() && left.all(item => right.contains(item))
}

///|
/// The `aud` member of a token minted for these resources (RFC 7519 §4.1.3): the
/// client itself is the audience when the grant names no resource server, a
/// string when it names one, and an array of strings when it names several.
fn audience_claim(resources : Array[String], fallback : String) -> Json {
  match resources {
    [] => Json::string(fallback)
    [only] => Json::string(only)
    several => Json::array(several.map(Json::string))
  }
}

///|
/// Write a resource list into a snapshot or store record. One resource stays a
/// string so documents written before multi-resource support restore unchanged.
fn write_resources(
  fields : Map[String, Json],
  resources : Array[String],
) -> Unit {
  match resources {
    [] => ()
    [only] => fields["resource"] = Json::string(only)
    several => fields["resource"] = Json::array(several.map(Json::string))
  }
}

///|
/// Read a resource list back from a snapshot or store record, accepting both the
/// single string older documents carry and the array a multi-resource grant
/// writes. A malformed member yields no resources, matching how this field has
/// always been tolerated.
fn read_resources(json : Json) -> Array[String] {
  match json {
    { "resource": String(value), .. } => [value]
    { "resource": Array(items), .. } => {
      let values : Array[String] = []
      for item in items {
        guard item is String(value) else { return [] }
        values.push(value)
      }
      values
    }
    _ => []
  }
}

///|
/// The content-encryption algorithms this build seals tokens with. RFC 7518
/// names four of them; a client that already speaks CBC-HMAC should not be turned
/// away for want of a second AEAD.
fn id_token_encryption_enc_values() -> Array[String] {
  ["A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"]
}

///|
/// The key-management algorithms this build can seal a token with. `RSA1_5` is
/// refused on purpose: its padding oracle is the reason `RSA-OAEP` exists.
fn token_encryption_alg_values() -> Array[String] {
  ["RSA-OAEP", "RSA-OAEP-256"]
}

///|
/// The signing algorithms this build can produce for a signed UserInfo response.
fn userinfo_signing_alg_values() -> Array[String] {
  ["RS256"]
}

///|
/// One encrypted response shape shared by ID Tokens, UserInfo and introspection:
/// a supported key-management algorithm, a supported content-encryption algorithm
/// and a registered key to encrypt to.
fn valid_encrypted_response(
  alg : String?,
  enc : String?,
  jwks : Array[Jwk],
) -> Bool {
  match alg {
    None => enc is None
    Some(alg) => {
      let enc_ok = match enc {
        None => true
        Some(enc) => id_token_encryption_enc_values().contains(enc)
      }
      token_encryption_alg_values().contains(alg) && enc_ok && !jwks.is_empty()
    }
  }
}

///|
/// RFC 7662 §2.1: a client may require its introspection answers signed, and the
/// algorithm has to be one this build signs with — otherwise the deployment would
/// have to pretend, or quietly answer in plain JSON to a client that asked for a
/// signature.
fn valid_introspection_signing(client : Client) -> Bool {
  let signed_ok = match client.introspection_signed_response_alg {
    None => true
    Some(alg) => introspection_signing_alg_values().contains(alg)
  }
  guard signed_ok else { return false }
  match client.introspection_encrypted_response_alg {
    None => client.introspection_encrypted_response_enc is None
    Some(_) =>
      valid_encrypted_response(
        client.introspection_encrypted_response_alg,
        client.introspection_encrypted_response_enc,
        client.jwks,
      )
  }
}

///|
/// OIDC Core 5.2: an encrypted ID Token needs an algorithm this build can seal
/// with and a registered asymmetric key to seal it to.
fn valid_id_token_encryption(client : Client) -> Bool {
  valid_encrypted_response(
    client.id_token_encrypted_response_alg,
    client.id_token_encrypted_response_enc,
    client.jwks,
  )
}

///|
/// OIDC Core 5.3.2: a signed UserInfo response names an algorithm this build
/// signs with; an encrypted one also needs its signed form and the client's key.
fn valid_userinfo_response(client : Client) -> Bool {
  let signed_ok = match client.userinfo_signed_response_alg {
    None => true
    Some(alg) => userinfo_signing_alg_values().contains(alg)
  }
  guard signed_ok else { return false }
  match client.userinfo_encrypted_response_alg {
    None => client.userinfo_encrypted_response_enc is None
    Some(_) =>
      client.userinfo_signed_response_alg is Some(_) &&
      valid_encrypted_response(
        client.userinfo_encrypted_response_alg,
        client.userinfo_encrypted_response_enc,
        client.jwks,
      )
  }
}

///|
/// Register a listener for one protocol event (upstream `provider.on`).
/// Registrations chain, so `provider.on(a, f).on(b, g)` works as upstream.
pub fn Provider::on(
  self : Provider,
  event : String,
  listener : EventListener,
) -> Provider {
  match self.listeners.get(event) {
    Some(existing) => existing.push(listener)
    None => {
      let fresh : Array[EventListener] = [listener]
      self.listeners[event] = fresh
    }
  }
  self
}

///|
/// Emit one protocol event to the listeners registered for it.
pub fn Provider::emit(self : Provider, event : String, payload : Json) -> Unit {
  match self.listeners.get(event) {
    Some(listeners) =>
      for listener in listeners {
        listener(payload)
      }
    None => ()
  }
}

///|
/// Remove every listener registered for one event.
pub fn Provider::off(self : Provider, event : String) -> Unit {
  ignore(self.listeners.remove(event))
}

///|
/// The cookie configuration this deployment uses (upstream `configuration.cookies`).
pub fn Provider::cookies(self : Provider) -> Cookies {
  self.cookies
}

///|
/// Whether POST is mounted on the authorization and end-session endpoints
/// (upstream `configuration.enableHttpPostMethods`).
pub fn Provider::enable_http_post_methods(self : Provider) -> Bool {
  self.enable_http_post_methods
}

///|
/// The configured cookie name for `session`, `interaction` or `resume`
/// (upstream `provider.cookieName`), or None for an unknown kind.
pub fn Provider::cookie_name(self : Provider, kind : String) -> String? {
  self.cookies.name(kind)
}

///|
/// One `response_type` value in the canonical form upstream `checkResponseTypes`
/// stores: parts deduplicated and ordered `code`, `id_token`, `token`, with `none`
/// alone. None when the value is not a response type this profile serves: an
/// unknown part, `none` combined with anything, or a bare `token`.
fn canonical_response_type(value : String) -> String? {
  let mut has_code = false
  let mut has_id_token = false
  let mut has_token = false
  let mut has_none = false
  let mut parts = 0
  for part in value.split(" ") {
    match part.to_owned() {
      "code" =>
        if !has_code {
          has_code = true
          parts += 1
        }
      "id_token" =>
        if !has_id_token {
          has_id_token = true
          parts += 1
        }
      "token" =>
        if !has_token {
          has_token = true
          parts += 1
        }
      "none" =>
        if !has_none {
          has_none = true
          parts += 1
        }
      _ => return None
    }
  }
  guard parts > 0 else { return None }
  guard !has_none || parts == 1 else { return None }
  guard !has_token || parts > 1 else { return None }
  let ordered : Array[String] = []
  if has_code {
    ordered.push("code")
  }
  if has_id_token {
    ordered.push("id_token")
  }
  if has_token {
    ordered.push("token")
  }
  if has_none {
    ordered.push("none")
  }
  Some(ordered.join(" "))
}

///|
/// Validate and canonicalize a list of response types (upstream
/// `configuration.responseTypes` and client metadata `response_types`).
fn canonical_response_types(
  values : Array[String],
) -> Result[Array[String], String] {
  let accepted : Array[String] = []
  for value in values {
    match canonical_response_type(value) {
      Some(canonical) =>
        if !accepted.contains(canonical) {
          accepted.push(canonical)
        }
      None => return Err("unsupported response type: " + value)
    }
  }
  Ok(accepted)
}

///|
/// The response types one client may request: its own registered subset, or the
/// deployment's configured set when the client does not name any.
fn restrict_client_response_types(
  client : Client,
  supported : Array[String],
) -> Result[Array[String], String] {
  if client.response_types.is_empty() {
    return Ok(supported.copy())
  }
  let accepted : Array[String] = []
  for value in client.response_types {
    match canonical_response_type(value) {
      Some(canonical) =>
        if supported.contains(canonical) {
          if !accepted.contains(canonical) {
            accepted.push(canonical)
          }
        } else {
          return Err("client response type is not configured: " + value)
        }
      None => return Err("unsupported client response type: " + value)
    }
  }
  Ok(accepted)
}

///|
/// Whether a canonical response type carries one component.
fn response_type_requests(response_type : String, component : String) -> Bool {
  response_type.split(" ").collect().any(part => part.to_owned() == component)
}

///|
/// The upstream default `responseTypes`: the code flow, the hybrid code
/// + id_token flow, the implicit id_token flow and `none`. Implicit access
/// tokens are not supported by default (RFC 9700).
pub fn default_response_types() -> Array[String] {
  ["code id_token", "code", "id_token", "none"]
}

///|
/// Supported `response_type` values in canonical form (upstream
/// `configuration.responseTypes`).
pub fn Provider::response_types(self : Provider) -> Array[String] {
  self.response_types.copy()
}

///|
/// The subject identifier types this deployment supports (upstream
/// `configuration.subjectTypes`).
pub fn Provider::subject_types(self : Provider) -> Array[String] {
  self.subject_types.copy()
}

///|
/// The pairwise identifier implementation, when the deployment supplied one.
pub fn Provider::pairwise_identifier(self : Provider) -> PairwiseIdentifier? {
  self.pairwise_identifier
}

///|
/// The `sub` a client sees for an account: unchanged for a public client, and
/// the configured `pairwiseIdentifier(subject, client)` for a pairwise one.
/// Provider validation guarantees a pairwise client has an implementation.
pub fn Provider::subject_identifier(
  self : Provider,
  client : Client,
  subject : String,
) -> String {
  if client.subject_type == "pairwise" {
    match self.pairwise_identifier {
      Some(identifier) => identifier(subject, client)
      // Validation refuses a pairwise client without an implementation; keep
      // the account identifier rather than failing at token issue time.
      None => subject
    }
  } else {
    subject
  }
}

///|
/// Deployment-defined client metadata properties and validator (upstream
/// `configuration.extraClientMetadata`).
pub fn Provider::extra_client_metadata(self : Provider) -> ExtraClientMetadata {
  self.extra_client_metadata
}
