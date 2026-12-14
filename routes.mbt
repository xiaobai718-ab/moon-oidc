///|
/// Endpoint paths, relative to the issuer (upstream `configuration.routes`).
///
/// The defaults are the upstream defaults, so a deployment that configures nothing serves
/// the same URLs as a default node-oidc-provider: `/auth`, `/token`, `/me`, `/reg`,
/// `/session/end`, `/token/introspection`, `/token/revocation`, `/device/auth`, `/device`,
/// `/backchannel`, `/request`, `/credential`, `/jwks`, `/challenge`.
pub struct Routes {
  priv authorization : String
  priv backchannel_authentication : String
  priv challenge : String
  priv code_verification : String
  priv credential : String
  priv device_authorization : String
  priv end_session : String
  priv introspection : String
  priv jwks : String
  priv pushed_authorization_request : String
  priv registration : String
  priv revocation : String
  priv token : String
  priv userinfo : String
}

///|
/// The upstream defaults (`lib/helpers/defaults.js#routes`).
pub fn Routes::default() -> Routes {
  {
    authorization: "/auth",
    backchannel_authentication: "/backchannel",
    challenge: "/challenge",
    code_verification: "/device",
    credential: "/credential",
    device_authorization: "/device/auth",
    end_session: "/session/end",
    introspection: "/token/introspection",
    jwks: "/jwks",
    pushed_authorization_request: "/request",
    registration: "/reg",
    revocation: "/token/revocation",
    token: "/token",
    userinfo: "/me",
  }
}

///|
/// A route must be an absolute path starting with `/` and must not carry a query string
/// or fragment: a deployment cannot move an endpoint to "token?x=1".
fn valid_route(name : String, path : String) -> Result[Unit, String] {
  guard path.length() > 1 && path[0] == '/' else {
    return Err("route \{name} must start with /")
  }
  guard !path.contains("?") && !path.contains("#") else {
    return Err("route \{name} must not contain a query string or fragment")
  }
  Ok(())
}

///|
/// Start from the defaults and remap the endpoints a deployment cares about.
pub fn Routes::new(
  authorization~ : String? = None,
  backchannel_authentication~ : String? = None,
  challenge~ : String? = None,
  code_verification~ : String? = None,
  credential~ : String? = None,
  device_authorization~ : String? = None,
  end_session~ : String? = None,
  introspection~ : String? = None,
  jwks~ : String? = None,
  pushed_authorization_request~ : String? = None,
  registration~ : String? = None,
  revocation~ : String? = None,
  token~ : String? = None,
  userinfo~ : String? = None,
) -> Result[Routes, String] {
  let base = Routes::default()
  let table : Routes = {
    authorization: authorization.unwrap_or(base.authorization),
    backchannel_authentication: backchannel_authentication.unwrap_or(
      base.backchannel_authentication,
    ),
    challenge: challenge.unwrap_or(base.challenge),
    code_verification: code_verification.unwrap_or(base.code_verification),
    credential: credential.unwrap_or(base.credential),
    device_authorization: device_authorization.unwrap_or(
      base.device_authorization,
    ),
    end_session: end_session.unwrap_or(base.end_session),
    introspection: introspection.unwrap_or(base.introspection),
    jwks: jwks.unwrap_or(base.jwks),
    pushed_authorization_request: pushed_authorization_request.unwrap_or(
      base.pushed_authorization_request,
    ),
    registration: registration.unwrap_or(base.registration),
    revocation: revocation.unwrap_or(base.revocation),
    token: token.unwrap_or(base.token),
    userinfo: userinfo.unwrap_or(base.userinfo),
  }
  let values = [
    ("authorization", table.authorization),
    ("backchannel_authentication", table.backchannel_authentication),
    ("challenge", table.challenge),
    ("code_verification", table.code_verification),
    ("credential", table.credential),
    ("device_authorization", table.device_authorization),
    ("end_session", table.end_session),
    ("introspection", table.introspection),
    ("jwks", table.jwks),
    ("pushed_authorization_request", table.pushed_authorization_request),
    ("registration", table.registration),
    ("revocation", table.revocation),
    ("token", table.token),
    ("userinfo", table.userinfo),
  ]
  for (name, path) in values {
    match valid_route(name, path) {
      Ok(_) => ()
      Err(reason) => return Err(reason)
    }
  }
  // Two endpoints at the same path would make one of them unreachable.
  let seen : Array[String] = []
  for (name, path) in values {
    for earlier in seen {
      guard earlier != path else {
        return Err("route \{name} duplicates another endpoint path: " + path)
      }
    }
    seen.push(path)
  }
  Ok(table)
}

///|
pub fn Routes::authorization(self : Routes) -> String {
  self.authorization
}

///|
pub fn Routes::backchannel_authentication(self : Routes) -> String {
  self.backchannel_authentication
}

///|
pub fn Routes::challenge(self : Routes) -> String {
  self.challenge
}

///|
pub fn Routes::code_verification(self : Routes) -> String {
  self.code_verification
}

///|
pub fn Routes::credential(self : Routes) -> String {
  self.credential
}

///|
pub fn Routes::device_authorization(self : Routes) -> String {
  self.device_authorization
}

///|
pub fn Routes::end_session(self : Routes) -> String {
  self.end_session
}

///|
pub fn Routes::introspection(self : Routes) -> String {
  self.introspection
}

///|
pub fn Routes::jwks(self : Routes) -> String {
  self.jwks
}

///|
pub fn Routes::pushed_authorization_request(self : Routes) -> String {
  self.pushed_authorization_request
}

///|
pub fn Routes::registration(self : Routes) -> String {
  self.registration
}

///|
pub fn Routes::revocation(self : Routes) -> String {
  self.revocation
}

///|
pub fn Routes::token(self : Routes) -> String {
  self.token
}

///|
pub fn Routes::userinfo(self : Routes) -> String {
  self.userinfo
}

///|
/// JSON form, for configuration round trips and diagnostics.
pub fn Routes::to_json(self : Routes) -> Json {
  {
    "authorization": Json::string(self.authorization),
    "backchannel_authentication": Json::string(self.backchannel_authentication),
    "challenge": Json::string(self.challenge),
    "code_verification": Json::string(self.code_verification),
    "credential": Json::string(self.credential),
    "device_authorization": Json::string(self.device_authorization),
    "end_session": Json::string(self.end_session),
    "introspection": Json::string(self.introspection),
    "jwks": Json::string(self.jwks),
    "pushed_authorization_request": Json::string(
      self.pushed_authorization_request,
    ),
    "registration": Json::string(self.registration),
    "revocation": Json::string(self.revocation),
    "token": Json::string(self.token),
    "userinfo": Json::string(self.userinfo),
  }
}
