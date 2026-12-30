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
/// Default metadata applied when a static or dynamically registered client
/// omits a property (upstream `clientDefaults`).
pub(all) struct ClientDefaults {
  token_endpoint_auth_method : String
  response_types : Array[String]
  grant_types : Array[String]
  require_signed_request_object : Bool
  require_pushed_authorization_requests : Bool
  request_object_encryption_alg : String?
  request_object_encryption_enc : String?
  dpop_bound_access_tokens : Bool
  tls_client_certificate_bound_access_tokens : Bool
}

///|
pub fn ClientDefaults::default() -> ClientDefaults {
  {
    token_endpoint_auth_method: client_auth_basic,
    response_types: ["code"],
    grant_types: ["authorization_code"],
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
  }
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
  /// Upstream client metadata `application_type` ("web" or "native").
  application_type : String
  /// Upstream client metadata `client_name`.
  client_name : String?
  /// Grant types this client may use (upstream client metadata `grant_types`).
  grant_types : Array[String]
  /// Response modes this client restricts itself to; empty means all.
  response_modes : Array[String]
  /// Default `max_age` applied when an authorization request omits it.
  default_max_age : Int64?
  redirect_uris : Array[String]
  scopes : Array[String]
  /// OIDC Core 3.1.2.1: the `response_type` values this client may request,
  /// as a subset of the deployment's configured set (upstream client metadata
  /// `response_types`). The upstream default is `["code"]`; an explicit empty
  /// array registers a client that may not use any authorization response type.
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
  jose : ClientJose
  ciba : CibaClient
  tls_client_subject : String?
  tls_subject_selector : (String, String)?
  backchannel_logout_uri : String?
  /// Upstream `backchannel_logout_session_required` (default false). A `sid`
  /// claim is only put in an ID Token when this is true and the client has a
  /// `backchannel_logout_uri` — upstream `Client#includeSid()`.
  backchannel_logout_session_required : Bool
  /// CIBA §10: where this client wants to be told that a backchannel request
  /// finished (ping and push delivery modes).
  client_notification_endpoint : String?
  post_logout_redirect_uris : Array[String]
  id_token_encrypted_response_alg : String?
  id_token_encrypted_response_enc : String?
  /// JARM response signing/encryption metadata (upstream client metadata).
  authorization_signed_response_alg : String?
  authorization_encrypted_response_alg : String?
  authorization_encrypted_response_enc : String?
  /// JAR signing algorithm this client registered (upstream client metadata).
  request_object_signing_alg : String?
  /// RFC 9101: every authorization request from this client must use a request
  /// object (upstream client metadata `require_signed_request_object`).
  require_signed_request_object : Bool
  /// RFC 9126: every authorization request from this client must use PAR
  /// (upstream client metadata `require_pushed_authorization_requests`).
  require_pushed_authorization_requests : Bool
  /// RFC 9101 §5.3: the algorithm this client requires for encrypted request
  /// objects (upstream client metadata `request_object_encryption_alg`).
  request_object_encryption_alg : String?
  /// Content encryption algorithm paired with `request_object_encryption_alg`
  /// (upstream client metadata `request_object_encryption_enc`).
  request_object_encryption_enc : String?
  /// RFC 9449: every access token minted for this client must be DPoP-bound
  /// (upstream client metadata `dpop_bound_access_tokens`).
  dpop_bound_access_tokens : Bool
  /// RFC 8705: every access token minted for this client must be certificate
  /// bound (upstream client metadata `tls_client_certificate_bound_access_tokens`).
  tls_client_certificate_bound_access_tokens : Bool
  /// Upstream `default_acr_values` and `require_auth_time` client metadata.
  default_acr_values : Array[String]
  require_auth_time : Bool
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
  priv mtls : MtlsOptions?
  priv certificate_bound_access_tokens : Bool
  priv require_dpop_nonce : Bool
  priv session_bound_tokens : Bool
  priv fapi : Bool
  priv fapi_profile : String?
  priv request_object_encryption : Bool
  priv ciba_delivery_modes : Array[String]
  priv credentials : Array[CredentialConfiguration]
  priv resources : Array[String]
  priv resource_server_resolver : ResourceServerResolver?
  priv extra_token_claims : ExtraTokenClaims?
  priv default_resource : DefaultResource?
  priv use_granted_resource : UseGrantedResource?
  /// Rules a dynamic registration has to pass before the client is stored.
  priv registration_rules : Array[RegistrationRule]
  /// Host-supplied registration policy implementations referenced by name.
  priv registration_policies : Map[String, RegistrationPolicy]
  /// RFC 7636 / RFC 9700 2.1.1: when a deployment wants a different PKCE policy it
  /// supplies one; the default requires PKCE for public clients and for FAPI.
  priv pkce_required : ((Client) -> Bool)?
  /// Artifact lifetimes (upstream `configuration.ttl`), with upstream defaults.
  priv ttl : Ttl
  /// Upstream `ttl.<Artifact>` is a function of the request context and the
  /// artifact. A deployment that needs that supplies this callback; it receives
  /// the artifact name and the table in effect, and answers the lifetime to use
  /// (None keeps the table's value).
  priv ttl_callback : ((String, Ttl) -> Int64?)?
  /// Refresh token rotation policy (upstream `configuration.rotateRefreshToken`).
  /// None applies the upstream default policy; a deployment may replace it.
  priv rotate_refresh_token : ((RefreshTokenFacts) -> Bool)?
  /// Whether a token response carries a refresh token (upstream
  /// `configuration.issueRefreshToken`). None applies the upstream default: a
  /// refresh token is issued only when the grant carries `offline_access` and
  /// the client is allowed the `refresh_token` grant.
  priv issue_refresh_token : ((IssueRefreshTokenFacts) -> Bool)?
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
  /// Access token serialization (upstream `configuration.formats`).
  priv formats : Formats
  /// JSON Web Algorithm allow-lists (upstream `configuration.enabledJWA`).
  priv enabled_jwa : EnabledJwa
  /// Deployment-supplied issuer keystore (upstream `configuration.jwks`).
  priv issuer_jwks : IssuerJwks?
  /// Extra request parameter names recognized on authorization endpoints
  /// (upstream `configuration.extraParams`).
  priv extra_params : Array[String]
  priv extra_param_validators : Map[String, ExtraParamValidator]
  priv attestation_key_resolver : AttestationKeyResolver?
  priv attestation_validator : AttestationValidator?
  priv metadata_document_cache : MetadataDocumentCache
  /// Maximum accepted clock skew in seconds (upstream `clockTolerance`).
  priv clock_tolerance : Int64
  /// Deployment-supplied CORS origin policy (upstream `clientBasedCORS`).
  priv client_based_cors : ((String, Client) -> Bool)?
  /// Supported client authentication methods (upstream `clientAuthMethods`).
  priv client_auth_methods_config : Array[String]
  /// Supported scopes (upstream `scopes`).
  priv scopes : Array[String]
  /// Per-scope claim mapping (upstream `claims`).
  priv claims : Map[String, Array[String]]
  /// Claims available independent of a scope (upstream `claims` null entries).
  priv global_claims : Array[String]
  /// Custom grant types registered through `Provider::register_grant_type`.
  priv custom_grants : Map[String, CustomGrantRegistration]
  /// Custom response modes registered through `Provider::register_response_mode`.
  priv custom_response_modes : Map[String, CustomResponseModeHandler]
  /// Deterministic attestation challenge generator, present when
  /// `features.attestClientAuth` is enabled.
  priv attest_challenge : ServerChallenge?
  /// Default client metadata (upstream `clientDefaults`).
  priv client_defaults : ClientDefaults
  /// Per-purpose external fetch response body limits (upstream
  /// `fetchResponseBodyLimits`). `-1` means unlimited.
  priv fetch_response_body_limits : Map[String, Int32]
  priv fetch_adapter : FetchAdapter?
  /// Model-name separated async adapter factory (upstream `Adapter`).
  priv adapter_factory : AdapterFactory?
  /// Additional authorization_details type names (upstream
  /// `features.richAuthorizationRequests.types`).
  priv rar_types : Array[String]
  /// Optional validator for deployment-defined authorization_details types.
  priv rar_validator : ((String, Json) -> Bool)?
}

///|
/// Upstream's default client authentication methods, extended by the methods
/// this deployment's feature switches make available.
fn default_client_auth_methods(
  trust_proxy_client_cert : Bool,
  attest_enabled : Bool,
  mtls : MtlsOptions?,
) -> Array[String] {
  let methods = [
    "client_secret_basic", "client_secret_jwt", "client_secret_post", "private_key_jwt",
    "none",
  ]
  if trust_proxy_client_cert ||
    (mtls is Some(options) && options.tls_client_auth) {
    methods.push("tls_client_auth")
  }
  if mtls is Some(options) && options.self_signed_tls_client_auth {
    methods.push("self_signed_tls_client_auth")
  }
  if attest_enabled {
    methods.push("attest_jwt_client_auth")
    methods.push("attest_jwt_client_auth_dpop")
  }
  methods
}

///|
/// The claim mapping MoonOIDC has always provided by default: `openid` yields
/// `sub`, `profile` yields `name`, and `email` yields `email`/`email_verified`.
fn default_claims_map() -> Map[String, Array[String]] {
  {
    "openid": ["sub"],
    "profile": ["name"],
    "email": ["email", "email_verified"],
  }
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
  mtls~ : MtlsOptions? = None,
  certificate_bound_access_tokens~ : Bool = false,
  require_dpop_nonce~ : Bool = false,
  session_bound_tokens~ : Bool = false,
  fapi~ : Bool = false,
  fapi_profile~ : String? = None,
  request_object_encryption~ : Bool = false,
  ciba_delivery_modes~ : Array[String] = ["poll"],
  credentials~ : Array[CredentialConfiguration] = [],
  resources~ : Array[String] = [],
  resource_server_resolver~ : ResourceServerResolver? = None,
  extra_token_claims~ : ExtraTokenClaims? = None,
  default_resource~ : DefaultResource? = None,
  use_granted_resource~ : UseGrantedResource? = None,
  registration_rules~ : Array[RegistrationRule] = [],
  registration_policies~ : Array[RegistrationPolicy] = [],
  pkce_required~ : ((Client) -> Bool)? = None,
  ttl~ : Ttl = Ttl::default(),
  ttl_callback~ : ((String, Ttl) -> Int64?)? = None,
  rotate_refresh_token~ : ((RefreshTokenFacts) -> Bool)? = None,
  issue_refresh_token~ : ((IssueRefreshTokenFacts) -> Bool)? = None,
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
  formats~ : Formats = Formats::default(),
  enabled_jwa~ : EnabledJwa = EnabledJwa::default(),
  extra_params~ : Array[String] = [],
  extra_param_validators~ : Map[String, ExtraParamValidator] = Map([]),
  attestation_key_resolver~ : AttestationKeyResolver? = None,
  attestation_validator~ : AttestationValidator? = None,
  challenge_secret~ : Bytes? = None,
  metadata_document_policy~ : MetadataDocumentPolicy = MetadataDocumentPolicy::default(),
  clock_tolerance~ : Int64 = 15L,
  client_based_cors~ : ((String, Client) -> Bool)? = None,
  client_auth_methods~ : Array[String]? = None,
  scopes~ : Array[String]? = None,
  claims~ : Map[String, Array[String]]? = None,
  global_claims~ : Array[String]? = None,
  client_defaults~ : ClientDefaults = ClientDefaults::default(),
  fetch_response_body_limits~ : Map[String, Int32]? = None,
  fetch_adapter~ : FetchAdapter? = None,
  adapter_factory~ : AdapterFactory? = None,
  rar_types~ : Array[String] = [],
  rar_validator~ : ((String, Json) -> Bool)? = None,
  issuer_jwks~ : Json? = None,
  external_signing_keys~ : Array[ExternalIssuerKey] = [],
) -> Result[Provider, ConfigError] {
  match challenge_secret {
    Some(secret) if secret.length() != 32 =>
      return Err(InvalidConfig("challengeSecret must be exactly 32 bytes"))
    _ => ()
  }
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
  let normalized_rar_types : Array[String] = []
  for kind in rar_types {
    guard !kind.is_empty() else {
      return Err(InvalidConfig("authorization detail types must not be empty"))
    }
    if !normalized_rar_types.contains(kind) {
      normalized_rar_types.push(kind)
    }
  }
  let normalized_fetch_limits : Map[String, Int32] = match
    fetch_response_body_limits {
    None => {
      let defaults : Map[String, Int32] = Map([])
      defaults["client_id metadata document"] = 5 * 1024
      defaults["jwks_uri"] = -1
      defaults["sector_identifier_uri"] = -1
      defaults
    }
    Some(table) => {
      let result : Map[String, Int32] = Map([])
      for purpose, limit in table {
        guard !purpose.is_empty() && (limit == -1 || limit > 0) else {
          return Err(InvalidConfig("invalid fetchResponseBodyLimits entry"))
        }
        result[purpose] = limit
      }
      result
    }
  }
  let normalized_extra_params : Array[String] = []
  let validators : Map[String, ExtraParamValidator] = Map([])
  for name, validator in extra_param_validators {
    guard !name.is_blank() else {
      return Err(InvalidConfig("extraParams validator name must not be empty"))
    }
    validators[name] = validator
    normalized_extra_params.push(name)
  }
  for name in extra_params {
    guard !name.is_empty() else {
      return Err(InvalidConfig("extraParams names must not be empty"))
    }
    if !normalized_extra_params.contains(name) {
      normalized_extra_params.push(name)
    }
  }
  guard clock_tolerance >= 0L else {
    return Err(InvalidConfig("clockTolerance must be non-negative"))
  }
  let issuer_jwks = if issuer_jwks is None && external_signing_keys.is_empty() {
    None
  } else {
    match
      IssuerJwks::from_config(
        issuer_jwks,
        external_keys=external_signing_keys,
        encryption_enabled=features.encryption(),
        external_signing_supported=features.external_signing_support(),
      ) {
      Ok(jwks) => Some(jwks)
      Err(reason) => return Err(InvalidConfig(reason))
    }
  }
  let enabled_jwa = match issuer_jwks {
    Some(jwks) =>
      match
        jwks.augment_enabled_jwa(
          enabled_jwa,
          encryption_enabled=features.encryption(),
        ) {
        Ok(value) => value
        Err(reason) => return Err(InvalidConfig(reason))
      }
    None => enabled_jwa
  }
  let fapi_profile = match fapi_profile {
    Some(profile) =>
      if profile == "1.0 Final" || profile == "2.0" {
        Some(profile)
      } else {
        return Err(InvalidConfig("'profile' must be '1.0 Final' or '2.0'"))
      }
    None if features.fapi() =>
      match features.fapi_profile() {
        Some(profile) => Some(profile)
        None =>
          return Err(InvalidConfig("'profile' must be '1.0 Final' or '2.0'"))
      }
    None if fapi => Some("2.0")
    None => None
  }
  // Provider.fapi and features.fapi are one switch: either selects the profile.
  let fapi = fapi_profile is Some(_)
  let supported_client_auth_methods = default_client_auth_methods(
    trust_proxy_client_cert,
    features.attest_client_auth(),
    mtls,
  )
  let normalized_client_auth_methods : Array[String] = match
    client_auth_methods {
    None => supported_client_auth_methods
    Some(values) => {
      guard !values.is_empty() else {
        return Err(InvalidConfig("clientAuthMethods must not be empty"))
      }
      let result : Array[String] = []
      for auth_method_value in values {
        guard supported_client_auth_methods.contains(auth_method_value) else {
          return Err(
            InvalidConfig(
              "unsupported clientAuthMethods value: " + auth_method_value,
            ),
          )
        }
        if !result.contains(auth_method_value) {
          result.push(auth_method_value)
        }
      }
      result
    }
  }
  let normalized_scopes : Array[String] = []
  let base_scopes = match scopes {
    Some(values) => values
    None => ["openid", "offline_access"]
  }
  for scope in base_scopes {
    guard valid_scope_token(scope) else {
      return Err(InvalidConfig("invalid scope value: " + scope))
    }
    if !normalized_scopes.contains(scope) {
      normalized_scopes.push(scope)
    }
  }
  let normalized_claims : Map[String, Array[String]] = match claims {
    None => default_claims_map()
    Some(table) => {
      let result : Map[String, Array[String]] = Map([])
      for scope, names in table {
        guard valid_scope_token(scope) && names.all(name => !name.is_empty()) else {
          return Err(InvalidConfig("invalid claims mapping entry"))
        }
        let unique : Array[String] = []
        for name in names {
          if !unique.contains(name) {
            unique.push(name)
          }
        }
        result[scope] = unique
      }
      result
    }
  }
  let openid_claims = normalized_claims.get("openid").unwrap_or([]).copy()
  if !openid_claims.contains("sub") {
    openid_claims.push("sub")
  }
  normalized_claims["openid"] = openid_claims
  for scope, _ in normalized_claims {
    if !normalized_scopes.contains(scope) {
      normalized_scopes.push(scope)
    }
  }
  let normalized_global_claims : Array[String] = match global_claims {
    None => ["acr", "sid", "auth_time", "iss"]
    Some(values) => {
      let result : Array[String] = []
      for value in values {
        guard !value.is_empty() else {
          return Err(InvalidConfig("global claim names must not be empty"))
        }
        if !result.contains(value) {
          result.push(value)
        }
      }
      result
    }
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
  guard !certificate_bound_access_tokens ||
    trust_proxy_client_cert ||
    mtls is Some(_) else {
    return Err(
      InvalidConfig(
        "certificate_bound_access_tokens requires trust_proxy_client_cert",
      ),
    )
  }
  guard !ciba_delivery_modes.is_empty() &&
    ciba_delivery_modes.all(mode => mode == "poll" || mode == "ping") else {
    return Err(InvalidConfig("ciba_delivery_modes accepts poll and ping"))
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
    // A client-required protocol constraint is only meaningful while the
    // feature that implements it is enabled.
    guard (!client.require_signed_request_object || features.request_objects()) &&
      (
        !client.require_pushed_authorization_requests ||
        features.pushed_authorization_requests()
      ) &&
      (!client.dpop_bound_access_tokens || features.dpop()) &&
      (
        !client.tls_client_certificate_bound_access_tokens ||
        certificate_bound_access_tokens
      ) else {
      return Err(InvalidClient(client.client_id))
    }
    // Upstream client_schema.js: only one proof of possession mechanism can be
    // required at a time, and neither is allowed with the token response type.
    guard !(client.dpop_bound_access_tokens &&
      client.tls_client_certificate_bound_access_tokens) else {
      return Err(InvalidClient(client.client_id))
    }
    if (
        client.dpop_bound_access_tokens ||
        client.tls_client_certificate_bound_access_tokens
      ) &&
      client_response_types.any(rt => response_type_requests(rt, "token")) {
      return Err(InvalidClient(client.client_id))
    }
    // RFC 9101 encrypted request object metadata: enc depends on alg (default
    // A128CBC-HS256) and both must be algorithms this deployment supports.
    let request_object_encryption_alg = client.request_object_encryption_alg
    let request_object_encryption_enc = match request_object_encryption_alg {
      Some(alg) => {
        guard enabled_jwa.request_object_encryption_alg_values().contains(alg) else {
          return Err(InvalidClient(client.client_id))
        }
        let enc = match client.request_object_encryption_enc {
          Some(enc) => enc
          None => "A128CBC-HS256"
        }
        guard enabled_jwa.request_object_encryption_enc_values().contains(enc) else {
          return Err(InvalidClient(client.client_id))
        }
        Some(enc)
      }
      None =>
        if client.request_object_encryption_enc is Some(_) {
          return Err(InvalidClient(client.client_id))
        } else {
          None
        }
    }
    let require_signed_request_object = client.require_signed_request_object ||
      (features.request_objects() && features.require_signed_request_object())
    let require_pushed_authorization_requests = client.require_pushed_authorization_requests ||
      (
        features.pushed_authorization_requests() &&
        features.require_pushed_authorization_requests()
      )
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
        features~,
        mtls_enabled=mtls is Some(_) || trust_proxy_client_cert,
        certificate_bound_access_tokens~,
      ) {
      Ok((_, extras)) => extras
      Err(reason) =>
        return Err(InvalidClientMetadata(client.client_id + ": " + reason))
    }
    guard valid_client_auth(client) else {
      return Err(InvalidClient(client.client_id))
    }
    guard normalized_client_auth_methods.contains(client.auth_method) else {
      return Err(InvalidClient(client.client_id))
    }
    // Registered public keys are key material (encryption, request objects),
    // not a credential, so they are checked here for every method.
    guard client.jwks.all(valid_jwk) && valid_client_jose(client, enabled_jwa) else {
      return Err(InvalidClient(client.client_id))
    }
    guard valid_ciba_client(client, ciba_delivery_modes, enabled_jwa) else {
      return Err(InvalidClient(client.client_id))
    }
    // OIDC Core 5.2: an encrypted ID Token needs a key to encrypt to and an
    // algorithm this build implements.
    guard valid_id_token_encryption(client, enabled=enabled_jwa) else {
      return Err(InvalidClient(client.client_id))
    }
    // RFC 7662 §2.1: a client asking for a signed introspection answer must
    // name an algorithm this deployment signs with.
    guard valid_introspection_signing(client, enabled=enabled_jwa) else {
      return Err(InvalidClient(client.client_id))
    }
    // OIDC Core 5.3.2: a signed/encrypted UserInfo response needs an algorithm
    // and, when encrypted, the client's public key.
    guard valid_userinfo_response(client, enabled=enabled_jwa) else {
      return Err(InvalidClient(client.client_id))
    }
    let request_object_alg_ok = match client.request_object_signing_alg {
      Some(alg) => enabled_jwa.request_object_signing_alg_values().contains(alg)
      None => true
    }
    guard request_object_alg_ok else {
      return Err(InvalidClient(client.client_id))
    }
    let authorization_alg_ok = match client.authorization_signed_response_alg {
      Some(alg) => enabled_jwa.authorization_signing_alg_values().contains(alg)
      None => true
    }
    guard authorization_alg_ok else {
      return Err(InvalidClient(client.client_id))
    }
    guard valid_encrypted_response(
      client.authorization_encrypted_response_alg,
      client.authorization_encrypted_response_enc,
      client.jwks,
      client=Some(client),
    ) else {
      return Err(InvalidClient(client.client_id))
    }
    guard client.default_acr_values.is_empty() ||
      client.default_acr_values.all(value => acr_values.contains(value)) else {
      return Err(InvalidClient(client.client_id))
    }
    // A FAPI deployment refuses symmetric or absent client authentication outright.
    guard !fapi || fapi_client_auth(client.auth_method) else {
      return Err(InvalidClient(client.client_id))
    }
    // A certificate method without an explicitly trusted proxy header can never
    // authenticate, so refuse it at configuration time instead of at runtime.
    guard client.auth_method != client_auth_tls ||
      trust_proxy_client_cert ||
      (mtls is Some(options) && options.tls_client_auth) else {
      return Err(InvalidClient(client.client_id))
    }
    guard client.post_logout_redirect_uris.all(uri => valid_redirect_uri(uri)) &&
      (match client.backchannel_logout_uri {
        Some(uri) => valid_redirect_uri(uri)
        None => true
      }) else {
      return Err(InvalidClient(client.client_id))
    }
    guard (
        client.application_type == "web" || client.application_type == "native"
      ) &&
      client.grant_types.all(item => !item.is_empty()) &&
      client.response_modes.all(item => !item.is_empty()) &&
      (match client.default_max_age {
        Some(value) => value >= 0L
        None => true
      }) else {
      return Err(InvalidClient(client.client_id))
    }
    registry[client.client_id] = {
      client_id: client.client_id,
      application_type: client.application_type,
      client_name: client.client_name,
      grant_types: client.grant_types.copy(),
      response_modes: client.response_modes.copy(),
      default_max_age: client.default_max_age,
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
      jose: client.jose,
      ciba: client.ciba,
      tls_client_subject: client.tls_client_subject,
      tls_subject_selector: client.tls_subject_selector,
      backchannel_logout_uri: client.backchannel_logout_uri,
      backchannel_logout_session_required: client.backchannel_logout_session_required,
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
      authorization_signed_response_alg: client.authorization_signed_response_alg,
      authorization_encrypted_response_alg: client.authorization_encrypted_response_alg,
      authorization_encrypted_response_enc: client.authorization_encrypted_response_enc,
      request_object_signing_alg: client.request_object_signing_alg,
      require_signed_request_object,
      require_pushed_authorization_requests,
      request_object_encryption_alg,
      request_object_encryption_enc,
      dpop_bound_access_tokens: client.dpop_bound_access_tokens,
      tls_client_certificate_bound_access_tokens: client.tls_client_certificate_bound_access_tokens,
      default_acr_values: client.default_acr_values.copy(),
      require_auth_time: client.require_auth_time,
      extra_metadata,
    }
  }
  let registration_policy_map : Map[String, RegistrationPolicy] = Map([])
  for policy in registration_policies {
    guard !policy.name.is_empty() else {
      return Err(InvalidConfig("registration policy name must not be empty"))
    }
    guard !registration_policy_map.contains(policy.name) else {
      return Err(InvalidConfig("duplicate registration policy: " + policy.name))
    }
    registration_policy_map[policy.name] = policy
  }
  Ok({
    issuer,
    clients: registry,
    dynamic_clients: memory_store(),
    trust_proxy_client_cert,
    mtls,
    certificate_bound_access_tokens,
    require_dpop_nonce,
    session_bound_tokens,
    fapi,
    fapi_profile,
    request_object_encryption,
    ciba_delivery_modes: ciba_delivery_modes.copy(),
    credentials: credentials.copy(),
    resources: resources.copy(),
    resource_server_resolver,
    extra_token_claims,
    default_resource,
    use_granted_resource,
    registration_rules: registration_rules.copy(),
    registration_policies: registration_policy_map,
    pkce_required,
    ttl,
    ttl_callback,
    rotate_refresh_token,
    issue_refresh_token,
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
    formats,
    enabled_jwa,
    issuer_jwks,
    extra_params: normalized_extra_params,
    extra_param_validators: validators,
    attestation_key_resolver,
    attestation_validator,
    metadata_document_cache: MetadataDocumentCache::new(
      metadata_document_policy,
    ),
    clock_tolerance,
    client_based_cors,
    client_auth_methods_config: normalized_client_auth_methods,
    scopes: normalized_scopes,
    claims: normalized_claims,
    global_claims: normalized_global_claims,
    custom_grants: Map([]),
    custom_response_modes: Map([]),
    attest_challenge: if features.attest_client_auth() {
      let secret = match challenge_secret {
        Some(bytes) => bytes
        None =>
          match @env.rand(32) {
            Some(bytes) => bytes
            None =>
              return Err(
                InvalidConfig("Cannot generate attestation challenge secret"),
              )
          }
      }
      match ServerChallenge::new(secret, "OAuth-Client-Attestation-PoP") {
        Ok(challenge) => Some(challenge)
        Err(reason) => return Err(InvalidConfig(reason))
      }
    } else {
      None
    },
    client_defaults,
    fetch_response_body_limits: normalized_fetch_limits,
    fetch_adapter,
    adapter_factory,
    rar_types: normalized_rar_types,
    rar_validator,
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
    "resume" | "authorization_resume" =>
      match uid {
        Some(uid) if !uid.is_empty() => Some(routes.authorization() + "/" + uid)
        _ => None
      }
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
pub fn Provider::requires_pkce(
  self : Provider,
  client : Client,
  pushed~ : Bool = false,
) -> Bool {
  match self.pkce_required {
    Some(policy) => policy(client)
    None =>
      client.auth_method == client_auth_none ||
      self.fapi_profile == Some("2.0") ||
      (self.fapi_profile == Some("1.0 Final") && pushed)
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
/// The lifetimes in effect for one artifact (upstream `ttl.<Artifact>` being a
/// function). Without a configured callback this is just the table; with one, its
/// answer replaces that artifact's entry.
pub fn Provider::ttl_for(self : Provider, artifact : String) -> Ttl {
  match self.ttl_callback {
    Some(callback) =>
      match callback(artifact, self.ttl) {
        Some(seconds) if seconds > 0L =>
          self.ttl.override_artifact(artifact, seconds)
        _ => self.ttl
      }
    None => self.ttl
  }
}

///|
/// Upstream `issueRefreshToken`: whether this token response gets a refresh
/// token. Without a configured callback the upstream default decides: only a
/// grant carrying `offline_access`, without a resource audience, for a client
/// allowed the `refresh_token` grant.
pub fn Provider::issue_refresh_token(
  self : Provider,
  facts : IssueRefreshTokenFacts,
) -> Bool {
  match self.issue_refresh_token {
    Some(policy) => policy(facts)
    None => default_issue_refresh_token(facts)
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
  let scopes = self.scopes_supported()
  let methods = self.client_auth_methods()
  let routes = self.routes
  let features = self.features
  let response_modes : Array[String] = ["form_post", "fragment", "query"]
  if features.web_message_response_mode() {
    response_modes.push("web_message")
  }
  if features.jwt_response_modes() {
    response_modes.push("jwt")
    response_modes.push("query.jwt")
    response_modes.push("fragment.jwt")
    response_modes.push("form_post.jwt")
    if features.web_message_response_mode() {
      response_modes.push("web_message.jwt")
    }
  }
  for name in self.custom_response_modes() {
    response_modes.push(name)
  }
  let fields : Map[String, Json] = {
    "issuer": self.issuer,
    "authorization_endpoint": self.issuer + routes.authorization(),
    "claims_parameter_supported": features.claims_parameter(),
    // Upstream discovery defaults (lib/helpers/defaults.js#discovery).
    "claim_types_supported": ["normal"],
    "authorization_response_iss_parameter_supported": true,
    "request_parameter_supported": true,
    "request_uri_parameter_supported": false,
    "request_object_signing_alg_values_supported": self.enabled_jwa.request_object_signing_alg_values(),
    "token_endpoint": self.issuer + routes.token(),
    "jwks_uri": self.issuer + routes.jwks(),
    "response_types_supported": Json::array(
      self.response_types.map(Json::string),
    ),
    "response_modes_supported": response_modes,
    "authorization_signing_alg_values_supported": self.enabled_jwa.authorization_signing_alg_values(),
    // Upstream discovery.js publishes the JARM encryption algorithms only while
    // `features.encryption` is on; this build serves JARM encryption through the
    // same RSA-OAEP + AEAD inventory as the other encrypted responses.
    "authorization_encryption_alg_values_supported": self.enabled_jwa.id_token_encryption_alg_values(),
    "authorization_encryption_enc_values_supported": self.enabled_jwa.id_token_encryption_enc_values(),
    "subject_types_supported": self.subject_types,
    "id_token_signing_alg_values_supported": self.enabled_jwa.id_token_signing_alg_values(),
    "id_token_encryption_alg_values_supported": self.enabled_jwa.id_token_encryption_alg_values(),
    "id_token_encryption_enc_values_supported": self.enabled_jwa.id_token_encryption_enc_values(),
    "dpop_signing_alg_values_supported": self.enabled_jwa.dpop_signing_alg_values(),
    "token_endpoint_auth_methods_supported": methods,
    "code_challenge_methods_supported": ["S256"],
    "scopes_supported": scopes,
    "claims_supported": self.claims_supported(),
  }
  if !self.acr_values.is_empty() {
    fields["acr_values_supported"] = Json::array(
      self.acr_values.map(Json::string),
    )
  }
  // Upstream lib/actions/discovery.js only publishes these when the feature
  // policy requires them for every client.
  if features.request_objects() && features.require_signed_request_object() {
    fields["require_signed_request_object"] = Json::boolean(true)
  }
  // Discovery only describes capabilities this deployment actually serves: a disabled
  // feature takes its endpoint (and the grant types that depend on it) out of the
  // document, exactly as if it were not mounted.
  // Upstream configuration.js#collectGrantTypes derives the advertised grants
  // from the configured response types: `implicit` exists only when one of them
  // asks for a front-channel access token, `authorization_code` only when one
  // asks for a code.
  let grants : Array[String] = []
  // Upstream lib/helpers/client_schema.js treats `id_token` like `token` here: a
  // response type that returns an ID Token without a code is an implicit flow, so
  // the grant is advertised whenever either component is configured.
  if self.response_types.any(rt => {
      response_type_requests(rt, "token") ||
      response_type_requests(rt, "id_token")
    }) {
    grants.push("implicit")
  }
  if self.response_types.any(rt => response_type_requests(rt, "code")) {
    grants.push("authorization_code")
  }
  grants.push("refresh_token")
  if features.client_credentials() {
    grants.push("client_credentials")
  }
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
    fields["backchannel_user_code_parameter_supported"] = Json::boolean(true)
    // Upstream filters the asymmetric request-object algorithms for CIBA; request
    // objects are always available in this build, so the member is always present.
    fields["backchannel_authentication_request_signing_alg_values_supported"] = Json::array(
      self.enabled_jwa
      .request_object_signing_alg_values()
      .filter(alg => !alg.has_prefix("HS"))
      .map(Json::string),
    )
  }
  if features.token_exchange() {
    grants.push(grant_type_token_exchange)
  }
  if features.openid4vci() {
    grants.push(grant_type_pre_authorized_code)
  }
  for name in self.custom_grant_types() {
    grants.push(name)
  }
  fields["grant_types_supported"] = Json::array(grants.map(Json::string))
  // Upstream lib/actions/discovery.js: when richAuthorizationRequests is enabled
  // the member is emitted even with no configured types (as an empty array).
  fields["authorization_details_types_supported"] = Json::array(
    self.rar_types.map(Json::string),
  )
  if features.attest_client_auth() {
    fields["challenge_endpoint"] = Json::string(
      self.issuer + routes.challenge(),
    )
    let attest_algs = self.enabled_jwa.attest_signing_alg_values()
    fields["client_attestation_signing_alg_values_supported"] = Json::array(
      attest_algs.map(Json::string),
    )
    fields["client_attestation_pop_signing_alg_values_supported"] = Json::array(
      attest_algs.map(Json::string),
    )
    let pop_methods = ["attestation_pop_jwt", "dpop_combined"]
    match features.attest_additional_security_signal() {
      "optional" =>
        fields["client_attestation_pop_methods_supported"] = Json::array(
          [..pop_methods, "none"].map(Json::string),
        )
      "required" =>
        fields["client_attestation_pop_methods_supported"] = Json::array(
          pop_methods.map(Json::string),
        )
      _ => ()
    }
  }
  if features.client_id_metadata_document() {
    fields["client_id_metadata_document_supported"] = Json::boolean(true)
  }
  if features.pushed_authorization_requests() {
    fields["pushed_authorization_request_endpoint"] = Json::string(
      self.issuer + routes.pushed_authorization_request(),
    )
    if features.require_pushed_authorization_requests() {
      fields["require_pushed_authorization_requests"] = Json::boolean(true)
    }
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
        self.enabled_jwa.userinfo_signing_alg_values().map(Json::string),
      )
      fields["userinfo_encryption_alg_values_supported"] = Json::array(
        self.enabled_jwa.userinfo_encryption_alg_values().map(Json::string),
      )
      fields["userinfo_encryption_enc_values_supported"] = Json::array(
        self.enabled_jwa.userinfo_encryption_enc_values().map(Json::string),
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
        self.enabled_jwa.introspection_signing_alg_values().map(Json::string),
      )
      fields["introspection_encryption_alg_values_supported"] = Json::array(
        self.enabled_jwa.introspection_encryption_alg_values().map(Json::string),
      )
      fields["introspection_encryption_enc_values_supported"] = Json::array(
        self.enabled_jwa.introspection_encryption_enc_values().map(Json::string),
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
  if features.request_objects() &&
    (self.request_object_encryption || features.encryption()) {
    // RFC 9101 §5.3: a client may encrypt the request object to this deployment,
    // either with the RSA encryption key or by agreeing a key (RFC 7518 §4.6).
    fields["request_object_encryption_alg_values_supported"] = Json::array(
      self.enabled_jwa.request_object_encryption_alg_values().map(Json::string),
    )
    fields["request_object_encryption_enc_values_supported"] = Json::array(
      self.enabled_jwa.request_object_encryption_enc_values().map(Json::string),
    )
  }
  // Upstream configuration.js#checkClientAuthMethods filters
  // enabledJWA.clientAuthSigningAlgValues by the JWT client authentication
  // methods actually in use, and drops the member when none are.
  let client_auth_signing_algs : Array[String] = []
  let allowed_client_auth_algs = self.enabled_jwa.client_auth_signing_alg_values()
  for alg in allowed_client_auth_algs {
    if (alg.has_prefix("HS") && methods.contains(client_auth_secret_jwt)) ||
      (!alg.has_prefix("HS") && methods.contains(client_auth_private_key_jwt)) {
      client_auth_signing_algs.push(alg)
    }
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
  // Remove members for disabled features before merging deployment metadata.
  if !features.request_objects() {
    fields.remove("request_parameter_supported")
    fields.remove("request_object_signing_alg_values_supported")
  }
  if !features.jwt_response_modes() {
    fields.remove("authorization_signing_alg_values_supported")
    fields.remove("authorization_encryption_alg_values_supported")
    fields.remove("authorization_encryption_enc_values_supported")
  }
  if !features.encryption() {
    for
      prefix in [
        "id_token", "userinfo", "introspection", "authorization", "request_object",
      ] {
      fields.remove(prefix + "_encryption_alg_values_supported")
      fields.remove(prefix + "_encryption_enc_values_supported")
    }
  }
  if !features.dpop() {
    fields.remove("dpop_signing_alg_values_supported")
  }
  if !features.rich_authorization_requests() {
    fields.remove("authorization_details_types_supported")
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
