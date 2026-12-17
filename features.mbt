///|
/// Feature switches (upstream `configuration.features`).
///
/// Each switch turns an endpoint (and its discovery metadata, and the grant types that
/// depend on it) on or off. MoonOIDC defaults every feature it implements to on, so an
/// existing deployment keeps working without a feature table; upstream's own defaults are
/// opt-in. This difference is recorded in docs/parity/DIVERGENCES.md (D-012).
pub struct Features {
  priv userinfo : Bool
  priv introspection : Bool
  priv revocation : Bool
  priv device_flow : Bool
  priv ciba : Bool
  priv pushed_authorization_requests : Bool
  priv registration : Bool
  priv registration_management : Bool
  priv registration_rotate_access_token : Bool
  priv rp_initiated_logout : Bool
  priv backchannel_logout : Bool
  priv jwt_userinfo : Bool
  priv jwt_introspection : Bool
  priv web_message_response_mode : Bool
  priv attest_client_auth : Bool
  priv attest_additional_security_signal : String
  priv client_id_metadata_document : Bool
  priv openid4vci : Bool
}

///|
/// Everything MoonOIDC implements is on.
pub fn Features::default() -> Features {
  {
    userinfo: true,
    introspection: true,
    revocation: true,
    device_flow: true,
    ciba: true,
    pushed_authorization_requests: true,
    registration: true,
    registration_management: true,
    // Upstream defaults this to true: an update rotates the registration access token
    // (lib/helpers/defaults.js#features.registrationManagement).
    registration_rotate_access_token: true,
    rp_initiated_logout: true,
    backchannel_logout: true,
    jwt_userinfo: true,
    jwt_introspection: true,
    web_message_response_mode: true,
    attest_client_auth: false,
    attest_additional_security_signal: "false",
    client_id_metadata_document: false,
    openid4vci: true,
  }
}

///|
/// Turn features off (or back on) one by one.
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
  rp_initiated_logout~ : Bool? = None,
  backchannel_logout~ : Bool? = None,
  jwt_userinfo~ : Bool? = None,
  jwt_introspection~ : Bool? = None,
  web_message_response_mode~ : Bool? = None,
  attest_client_auth~ : Bool? = None,
  attest_additional_security_signal~ : String? = None,
  client_id_metadata_document~ : Bool? = None,
  openid4vci~ : Bool? = None,
) -> Result[Features, String] {
  let base = Features::default()
  let userinfo_value = userinfo.unwrap_or(base.userinfo)
  let introspection_value = introspection.unwrap_or(base.introspection)
  // The dependent switches follow their parent when not named: turning UserInfo
  // or introspection off must not require naming them too, while explicitly
  // enabling one without its parent is still refused below.
  let jwt_userinfo_value = match jwt_userinfo {
    Some(value) => value
    None => base.jwt_userinfo && userinfo_value
  }
  let jwt_introspection_value = match jwt_introspection {
    Some(value) => value
    None => base.jwt_introspection && introspection_value
  }
  let table : Features = {
    userinfo: userinfo_value,
    introspection: introspection_value,
    revocation: revocation.unwrap_or(base.revocation),
    device_flow: device_flow.unwrap_or(base.device_flow),
    ciba: ciba.unwrap_or(base.ciba),
    pushed_authorization_requests: pushed_authorization_requests.unwrap_or(
      base.pushed_authorization_requests,
    ),
    registration: registration.unwrap_or(base.registration),
    registration_management: registration_management.unwrap_or(
      base.registration_management,
    ),
    registration_rotate_access_token: registration_rotate_access_token.unwrap_or(
      base.registration_rotate_access_token,
    ),
    rp_initiated_logout: rp_initiated_logout.unwrap_or(base.rp_initiated_logout),
    backchannel_logout: backchannel_logout.unwrap_or(base.backchannel_logout),
    jwt_userinfo: jwt_userinfo_value,
    jwt_introspection: jwt_introspection_value,
    web_message_response_mode: web_message_response_mode.unwrap_or(
      base.web_message_response_mode,
    ),
    attest_client_auth: attest_client_auth.unwrap_or(base.attest_client_auth),
    attest_additional_security_signal: attest_additional_security_signal.unwrap_or(
      base.attest_additional_security_signal,
    ),
    client_id_metadata_document: client_id_metadata_document.unwrap_or(
      base.client_id_metadata_document,
    ),
    openid4vci: openid4vci.unwrap_or(base.openid4vci),
  }
  guard table.attest_additional_security_signal == "false" ||
    table.attest_additional_security_signal == "optional" ||
    table.attest_additional_security_signal == "required" else {
    return Err(
      "features.attestClientAuth.additionalSecuritySignal must be false, optional, or required",
    )
  }
  // Registration management is defined as operations on registered clients: without the
  // registration endpoint there is nothing to manage.
  guard !table.registration_management || table.registration else {
    return Err("registrationManagement requires registration")
  }
  guard !table.jwt_userinfo || table.userinfo else {
    return Err("jwtUserinfo is only available in conjunction with userinfo")
  }
  guard !table.jwt_introspection || table.introspection else {
    return Err(
      "jwtIntrospection is only available in conjunction with introspection",
    )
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
pub fn Features::attest_additional_security_signal(self : Features) -> String {
  self.attest_additional_security_signal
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
/// JSON form, for diagnostics.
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
    "rpInitiatedLogout": Json::boolean(self.rp_initiated_logout),
    "backchannelLogout": Json::boolean(self.backchannel_logout),
    "jwtUserinfo": Json::boolean(self.jwt_userinfo),
    "jwtIntrospection": Json::boolean(self.jwt_introspection),
    "webMessageResponseMode": Json::boolean(self.web_message_response_mode),
    "attestClientAuth": Json::boolean(self.attest_client_auth),
    "clientIdMetadataDocument": Json::boolean(self.client_id_metadata_document),
    "openid4vci": Json::boolean(self.openid4vci),
  }
}
