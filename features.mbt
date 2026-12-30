///|
/// Upstream `features.registration.initialAccessToken`: disabled, a static
/// deployment credential, or adapter-backed tokens stored in the provider.
pub(all) enum RegistrationInitialAccessMode {
  RegistrationInitialAccessDisabled
  RegistrationInitialAccessStatic(String)
  RegistrationInitialAccessAdapterBacked
}

///|
/// Upstream v9.16.1 feature defaults. Optional extensions are opt-in.
pub struct Features {
  priv userinfo : Bool
  priv introspection : Bool
  priv revocation : Bool
  priv device_flow : Bool
  priv ciba : Bool
  priv pushed_authorization_requests : Bool
  /// Upstream `features.pushedAuthorizationRequests.requirePushedAuthorizationRequests`:
  /// every client must use PAR for authorization requests.
  priv require_pushed_authorization_requests : Bool
  priv registration : Bool
  priv registration_management : Bool
  priv registration_rotate_access_token : Bool
  priv registration_initial_access_token : RegistrationInitialAccessMode
  priv registration_policies : Array[String]
  priv rp_initiated_logout : Bool
  priv backchannel_logout : Bool
  priv jwt_userinfo : Bool
  priv jwt_introspection : Bool
  priv web_message_response_mode : Bool
  priv attest_client_auth : Bool
  priv client_id_metadata_document : Bool
  priv openid4vci : Bool
  priv claims_parameter : Bool
  priv client_credentials : Bool
  priv dev_interactions : Bool
  priv dpop : Bool
  priv encryption : Bool
  priv fapi : Bool
  /// Selected FAPI profile when fapi is enabled (upstream `features.fapi.profile`).
  priv fapi_profile : String?
  priv jwt_response_modes : Bool
  priv request_objects : Bool
  /// Upstream `features.requestObjects.requireSignedRequestObject`: every
  /// authorization request must be a signed request object.
  priv require_signed_request_object : Bool
  priv resource_indicators : Bool
  priv rich_authorization_requests : Bool
  priv rp_metadata_choices : Bool
  priv external_signing_support : Bool
  priv token_exchange : Bool
  priv attest_additional_security_signal : String
}

///|
pub fn Features::default() -> Features {
  {
    userinfo: true,
    introspection: false,
    revocation: false,
    device_flow: false,
    ciba: false,
    pushed_authorization_requests: true,
    require_pushed_authorization_requests: false,
    registration: false,
    registration_management: false,
    registration_rotate_access_token: true,
    registration_initial_access_token: RegistrationInitialAccessDisabled,
    registration_policies: [],
    rp_initiated_logout: true,
    backchannel_logout: false,
    jwt_userinfo: false,
    jwt_introspection: false,
    web_message_response_mode: false,
    attest_client_auth: false,
    client_id_metadata_document: false,
    openid4vci: false,
    claims_parameter: false,
    client_credentials: false,
    dev_interactions: true,
    dpop: true,
    encryption: false,
    fapi: false,
    fapi_profile: None,
    jwt_response_modes: false,
    request_objects: false,
    require_signed_request_object: false,
    resource_indicators: true,
    rich_authorization_requests: false,
    rp_metadata_choices: false,
    external_signing_support: false,
    token_exchange: false,
    attest_additional_security_signal: "false",
  }
}

///|
/// Explicit opt-in profile for demonstrations and extension test fixtures.
/// Experimental attestation and metadata-document discovery remain opt-in.
pub fn Features::all_enabled() -> Features {
  {
    ..Features::default(),
    introspection: true,
    revocation: true,
    device_flow: true,
    ciba: true,
    registration: true,
    registration_management: true,
    backchannel_logout: true,
    jwt_userinfo: true,
    jwt_introspection: true,
    web_message_response_mode: true,
    openid4vci: true,
    claims_parameter: true,
    client_credentials: true,
    encryption: true,
    // FAPI is a separately configured profile, not an extension switch: enabling
    // it requires a profile and asymmetric clients, so the fixture leaves it off.
    fapi: false,
    fapi_profile: None,
    jwt_response_modes: true,
    request_objects: true,
    rich_authorization_requests: true,
    rp_metadata_choices: true,
    external_signing_support: true,
    token_exchange: true,
  }
}

///|
pub fn Features::new(
  userinfo~ : Bool? = None,
  introspection~ : Bool? = None,
  revocation~ : Bool? = None,
  device_flow~ : Bool? = None,
  ciba~ : Bool? = None,
  pushed_authorization_requests~ : Bool? = None,
  registration~ : Bool? = None,
  registration_management~ : Bool? = None,
  registration_rotate_access_token~ : Bool? = None,
  registration_initial_access_token~ : RegistrationInitialAccessMode? = None,
  registration_policies~ : Array[String]? = None,
  rp_initiated_logout~ : Bool? = None,
  backchannel_logout~ : Bool? = None,
  jwt_userinfo~ : Bool? = None,
  jwt_introspection~ : Bool? = None,
  web_message_response_mode~ : Bool? = None,
  attest_client_auth~ : Bool? = None,
  client_id_metadata_document~ : Bool? = None,
  openid4vci~ : Bool? = None,
  claims_parameter~ : Bool? = None,
  client_credentials~ : Bool? = None,
  dev_interactions~ : Bool? = None,
  dpop~ : Bool? = None,
  encryption~ : Bool? = None,
  fapi~ : Bool? = None,
  fapi_profile~ : String? = None,
  jwt_response_modes~ : Bool? = None,
  request_objects~ : Bool? = None,
  require_signed_request_object~ : Bool? = None,
  require_pushed_authorization_requests~ : Bool? = None,
  resource_indicators~ : Bool? = None,
  rich_authorization_requests~ : Bool? = None,
  rp_metadata_choices~ : Bool? = None,
  external_signing_support~ : Bool? = None,
  token_exchange~ : Bool? = None,
  attest_additional_security_signal~ : String? = None,
  base~ : Features = Features::default(),
) -> Result[Features, String] {
  let table : Features = {
    userinfo: userinfo.unwrap_or(base.userinfo),
    introspection: introspection.unwrap_or(base.introspection),
    revocation: revocation.unwrap_or(base.revocation),
    device_flow: device_flow.unwrap_or(base.device_flow),
    ciba: ciba.unwrap_or(base.ciba),
    pushed_authorization_requests: pushed_authorization_requests.unwrap_or(
      base.pushed_authorization_requests,
    ),
    require_pushed_authorization_requests: require_pushed_authorization_requests.unwrap_or(
      base.require_pushed_authorization_requests,
    ),
    registration: registration.unwrap_or(base.registration),
    registration_management: registration_management.unwrap_or(
      base.registration_management,
    ),
    registration_rotate_access_token: registration_rotate_access_token.unwrap_or(
      base.registration_rotate_access_token,
    ),
    registration_initial_access_token: match registration_initial_access_token {
      Some(mode) => mode
      None => base.registration_initial_access_token
    },
    registration_policies: match registration_policies {
      Some(names) => names.copy()
      None => base.registration_policies.copy()
    },
    rp_initiated_logout: rp_initiated_logout.unwrap_or(base.rp_initiated_logout),
    backchannel_logout: backchannel_logout.unwrap_or(base.backchannel_logout),
    jwt_userinfo: jwt_userinfo.unwrap_or(
      base.jwt_userinfo && userinfo.unwrap_or(base.userinfo),
    ),
    jwt_introspection: jwt_introspection.unwrap_or(
      base.jwt_introspection && introspection.unwrap_or(base.introspection),
    ),
    web_message_response_mode: web_message_response_mode.unwrap_or(
      base.web_message_response_mode,
    ),
    attest_client_auth: attest_client_auth.unwrap_or(base.attest_client_auth),
    client_id_metadata_document: client_id_metadata_document.unwrap_or(
      base.client_id_metadata_document,
    ),
    openid4vci: openid4vci.unwrap_or(base.openid4vci),
    claims_parameter: claims_parameter.unwrap_or(base.claims_parameter),
    client_credentials: client_credentials.unwrap_or(base.client_credentials),
    dev_interactions: dev_interactions.unwrap_or(base.dev_interactions),
    dpop: dpop.unwrap_or(base.dpop),
    encryption: encryption.unwrap_or(base.encryption),
    fapi: fapi.unwrap_or(base.fapi),
    fapi_profile: match fapi_profile {
      Some(profile) => Some(profile)
      None => base.fapi_profile
    },
    jwt_response_modes: jwt_response_modes.unwrap_or(base.jwt_response_modes),
    request_objects: request_objects.unwrap_or(base.request_objects),
    require_signed_request_object: require_signed_request_object.unwrap_or(
      base.require_signed_request_object,
    ),
    resource_indicators: resource_indicators.unwrap_or(base.resource_indicators),
    rich_authorization_requests: rich_authorization_requests.unwrap_or(
      base.rich_authorization_requests,
    ),
    rp_metadata_choices: rp_metadata_choices.unwrap_or(base.rp_metadata_choices),
    external_signing_support: external_signing_support.unwrap_or(
      base.external_signing_support,
    ),
    token_exchange: token_exchange.unwrap_or(base.token_exchange),
    attest_additional_security_signal: attest_additional_security_signal.unwrap_or(
      base.attest_additional_security_signal,
    ),
  }
  guard ["false", "optional", "required"].contains(
    table.attest_additional_security_signal,
  ) else {
    return Err(
      "features.attestClientAuth.additionalSecuritySignal must be false, optional, or required",
    )
  }
  guard !table.registration_management || table.registration else {
    return Err("registrationManagement requires registration")
  }
  guard !(table.registration &&
    !table.registration_policies.is_empty() &&
    table.registration_initial_access_token is RegistrationInitialAccessDisabled) else {
    return Err(
      "registration policies are only available in conjunction with adapter-backed initial access tokens",
    )
  }
  guard !table.jwt_userinfo || table.userinfo else {
    return Err("jwtUserinfo is only available in conjunction with userinfo")
  }
  guard !table.jwt_introspection || table.introspection else {
    return Err(
      "jwtIntrospection is only available in conjunction with introspection",
    )
  }
  let profile_valid = match table.fapi_profile {
    None => true
    Some(profile) => profile == "1.0 Final" || profile == "2.0"
  }
  guard profile_valid && (!table.fapi || table.fapi_profile is Some(_)) else {
    return Err("'profile' must be '1.0 Final' or '2.0'")
  }
  Ok(table)
}

///|
pub fn Features::userinfo(self : Features) -> Bool {
  self.userinfo
}

///|
pub fn Features::introspection(self : Features) -> Bool {
  self.introspection
}

///|
pub fn Features::revocation(self : Features) -> Bool {
  self.revocation
}

///|
pub fn Features::device_flow(self : Features) -> Bool {
  self.device_flow
}

///|
pub fn Features::ciba(self : Features) -> Bool {
  self.ciba
}

///|
pub fn Features::pushed_authorization_requests(self : Features) -> Bool {
  self.pushed_authorization_requests
}

///|
pub fn Features::registration(self : Features) -> Bool {
  self.registration
}

///|
pub fn Features::registration_management(self : Features) -> Bool {
  self.registration_management
}

///|
pub fn Features::registration_rotate_access_token(self : Features) -> Bool {
  self.registration_rotate_access_token
}

///|
pub fn Features::registration_initial_access_token(
  self : Features,
) -> RegistrationInitialAccessMode {
  self.registration_initial_access_token
}

///|
pub fn Features::registration_policies(self : Features) -> Array[String] {
  self.registration_policies.copy()
}

///|
pub fn Features::rp_initiated_logout(self : Features) -> Bool {
  self.rp_initiated_logout
}

///|
pub fn Features::backchannel_logout(self : Features) -> Bool {
  self.backchannel_logout
}

///|
pub fn Features::jwt_userinfo(self : Features) -> Bool {
  self.jwt_userinfo
}

///|
pub fn Features::jwt_introspection(self : Features) -> Bool {
  self.jwt_introspection
}

///|
pub fn Features::web_message_response_mode(self : Features) -> Bool {
  self.web_message_response_mode
}

///|
pub fn Features::attest_client_auth(self : Features) -> Bool {
  self.attest_client_auth
}

///|
pub fn Features::client_id_metadata_document(self : Features) -> Bool {
  self.client_id_metadata_document
}

///|
pub fn Features::openid4vci(self : Features) -> Bool {
  self.openid4vci
}

///|
pub fn Features::claims_parameter(self : Features) -> Bool {
  self.claims_parameter
}

///|
pub fn Features::client_credentials(self : Features) -> Bool {
  self.client_credentials
}

///|
pub fn Features::dev_interactions(self : Features) -> Bool {
  self.dev_interactions
}

///|
pub fn Features::dpop(self : Features) -> Bool {
  self.dpop
}

///|
pub fn Features::encryption(self : Features) -> Bool {
  self.encryption
}

///|
pub fn Features::fapi(self : Features) -> Bool {
  self.fapi
}

///|
pub fn Features::fapi_profile(self : Features) -> String? {
  self.fapi_profile
}

///|
pub fn Features::jwt_response_modes(self : Features) -> Bool {
  self.jwt_response_modes
}

///|
pub fn Features::request_objects(self : Features) -> Bool {
  self.request_objects
}

///|
pub fn Features::require_signed_request_object(self : Features) -> Bool {
  self.require_signed_request_object
}

///|
pub fn Features::require_pushed_authorization_requests(self : Features) -> Bool {
  self.require_pushed_authorization_requests
}

///|
pub fn Features::resource_indicators(self : Features) -> Bool {
  self.resource_indicators
}

///|
pub fn Features::rich_authorization_requests(self : Features) -> Bool {
  self.rich_authorization_requests
}

///|
pub fn Features::rp_metadata_choices(self : Features) -> Bool {
  self.rp_metadata_choices
}

///|
pub fn Features::external_signing_support(self : Features) -> Bool {
  self.external_signing_support
}

///|
pub fn Features::token_exchange(self : Features) -> Bool {
  self.token_exchange
}

///|
pub fn Features::attest_additional_security_signal(self : Features) -> String {
  self.attest_additional_security_signal
}

///|
pub fn Features::to_json(self : Features) -> Json {
  {
    "userinfo": Json::boolean(self.userinfo),
    "introspection": Json::boolean(self.introspection),
    "revocation": Json::boolean(self.revocation),
    "deviceFlow": Json::boolean(self.device_flow),
    "ciba": Json::boolean(self.ciba),
    "pushedAuthorizationRequests": Json::boolean(
      self.pushed_authorization_requests,
    ),
    "registration": Json::boolean(self.registration),
    "registrationManagement": Json::boolean(self.registration_management),
    "rotateRegistrationAccessToken": Json::boolean(
      self.registration_rotate_access_token,
    ),
    "registrationInitialAccessToken": match
      self.registration_initial_access_token {
      RegistrationInitialAccessDisabled => Json::boolean(false)
      RegistrationInitialAccessStatic(token) => Json::string(token)
      RegistrationInitialAccessAdapterBacked => Json::boolean(true)
    },
    "registrationPolicies": Json::array(
      self.registration_policies.map(Json::string),
    ),
    "rpInitiatedLogout": Json::boolean(self.rp_initiated_logout),
    "backchannelLogout": Json::boolean(self.backchannel_logout),
    "jwtUserinfo": Json::boolean(self.jwt_userinfo),
    "jwtIntrospection": Json::boolean(self.jwt_introspection),
    "webMessageResponseMode": Json::boolean(self.web_message_response_mode),
    "attestClientAuth": Json::boolean(self.attest_client_auth),
    "clientIdMetadataDocument": Json::boolean(self.client_id_metadata_document),
    "openid4vci": Json::boolean(self.openid4vci),
    "claimsParameter": Json::boolean(self.claims_parameter),
    "clientCredentials": Json::boolean(self.client_credentials),
    "devInteractions": Json::boolean(self.dev_interactions),
    "dPoP": Json::boolean(self.dpop),
    "encryption": Json::boolean(self.encryption),
    "fapi": Json::boolean(self.fapi),
    "fapiProfile": match self.fapi_profile {
      Some(profile) => Json::string(profile)
      None => Json::null()
    },
    "jwtResponseModes": Json::boolean(self.jwt_response_modes),
    "requestObjects": Json::boolean(self.request_objects),
    "resourceIndicators": Json::boolean(self.resource_indicators),
    "richAuthorizationRequests": Json::boolean(self.rich_authorization_requests),
    "rpMetadataChoices": Json::boolean(self.rp_metadata_choices),
    "externalSigningSupport": Json::boolean(self.external_signing_support),
    "tokenExchange": Json::boolean(self.token_exchange),
  }
}
