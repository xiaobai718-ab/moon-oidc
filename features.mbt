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
  priv rp_initiated_logout : Bool
  priv backchannel_logout : Bool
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
    rp_initiated_logout: true,
    backchannel_logout: true,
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
  rp_initiated_logout~ : Bool? = None,
  backchannel_logout~ : Bool? = None,
) -> Result[Features, String] {
  let base = Features::default()
  let table : Features = {
    userinfo: userinfo.unwrap_or(base.userinfo),
    introspection: introspection.unwrap_or(base.introspection),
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
    rp_initiated_logout: rp_initiated_logout.unwrap_or(base.rp_initiated_logout),
    backchannel_logout: backchannel_logout.unwrap_or(base.backchannel_logout),
  }
  // Registration management is defined as operations on registered clients: without the
  // registration endpoint there is nothing to manage.
  guard !table.registration_management || table.registration else {
    return Err("registrationManagement requires registration")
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
pub fn Features::rp_initiated_logout(self : Features) -> Bool {
  self.rp_initiated_logout
}

///|
pub fn Features::backchannel_logout(self : Features) -> Bool {
  self.backchannel_logout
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
    "rpInitiatedLogout": Json::boolean(self.rp_initiated_logout),
    "backchannelLogout": Json::boolean(self.backchannel_logout),
  }
}
