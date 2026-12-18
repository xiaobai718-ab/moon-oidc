///|
/// Artifact lifetimes, in seconds (upstream `configuration.ttl`).
///
/// The defaults are the upstream defaults, so a deployment that configures nothing behaves
/// like a default node-oidc-provider: access and ID tokens live an hour, an authorization
/// code a minute, refresh grants, sessions and grants two weeks. Upstream also allows a
/// per-artifact function; here the whole table is a value, which the host can compute
/// however it likes before constructing the provider.
pub struct Ttl {
  priv access_token : Int64
  priv authorization_code : Int64
  priv backchannel_authentication_request : Int64
  priv client_credentials : Int64
  priv device_code : Int64
  priv grant : Int64
  priv id_token : Int64
  priv interaction : Int64
  priv pre_authorized_code : Int64
  priv refresh_token : Int64
  priv session : Int64
}

///|
/// The upstream defaults (`lib/helpers/defaults.js#ttl`).
pub fn Ttl::default() -> Ttl {
  {
    access_token: 60L * 60L,
    authorization_code: 60L,
    backchannel_authentication_request: 10L * 60L,
    client_credentials: 10L * 60L,
    device_code: 10L * 60L,
    grant: 14L * 24L * 60L * 60L,
    id_token: 60L * 60L,
    interaction: 60L * 60L,
    pre_authorized_code: 10L * 60L,
    refresh_token: 14L * 24L * 60L * 60L,
    session: 14L * 24L * 60L * 60L,
  }
}

///|
/// Start from the defaults and override what the deployment cares about. A lifetime must
/// be positive: zero or negative values are refused at configuration time rather than
/// producing artifacts that are already expired.
pub fn Ttl::new(
  access_token~ : Int64? = None,
  authorization_code~ : Int64? = None,
  backchannel_authentication_request~ : Int64? = None,
  client_credentials~ : Int64? = None,
  device_code~ : Int64? = None,
  grant~ : Int64? = None,
  id_token~ : Int64? = None,
  interaction~ : Int64? = None,
  pre_authorized_code~ : Int64? = None,
  refresh_token~ : Int64? = None,
  session~ : Int64? = None,
) -> Result[Ttl, String] {
  let base = Ttl::default()
  let table : Ttl = {
    access_token: access_token.unwrap_or(base.access_token),
    authorization_code: authorization_code.unwrap_or(base.authorization_code),
    backchannel_authentication_request: backchannel_authentication_request.unwrap_or(
      base.backchannel_authentication_request,
    ),
    client_credentials: client_credentials.unwrap_or(base.client_credentials),
    device_code: device_code.unwrap_or(base.device_code),
    grant: grant.unwrap_or(base.grant),
    id_token: id_token.unwrap_or(base.id_token),
    interaction: interaction.unwrap_or(base.interaction),
    pre_authorized_code: pre_authorized_code.unwrap_or(base.pre_authorized_code),
    refresh_token: refresh_token.unwrap_or(base.refresh_token),
    session: session.unwrap_or(base.session),
  }
  let values = [
    ("access_token", table.access_token),
    ("authorization_code", table.authorization_code),
    (
      "backchannel_authentication_request",
      table.backchannel_authentication_request,
    ),
    ("client_credentials", table.client_credentials),
    ("device_code", table.device_code),
    ("grant", table.grant),
    ("id_token", table.id_token),
    ("interaction", table.interaction),
    ("pre_authorized_code", table.pre_authorized_code),
    ("refresh_token", table.refresh_token),
    ("session", table.session),
  ]
  for (name, value) in values {
    guard value > 0L else {
      return Err("ttl.\{name} must be a positive number of seconds")
    }
  }
  Ok(table)
}

///|
/// The artifact a TTL applies to (upstream passes the model instance to the
/// `ttl.<Artifact>` callback; this profile names the artifact instead).
pub let ttl_access_token : String = "AccessToken"

///|
pub let ttl_authorization_code : String = "AuthorizationCode"

///|
pub let ttl_backchannel_authentication_request : String = "BackchannelAuthenticationRequest"

///|
pub let ttl_client_credentials : String = "ClientCredentials"

///|
pub let ttl_device_code : String = "DeviceCode"

///|
pub let ttl_grant : String = "Grant"

///|
pub let ttl_id_token : String = "IdToken"

///|
pub let ttl_interaction : String = "Interaction"

///|
pub let ttl_pre_authorized_code : String = "PreAuthorizedCode"

///|
pub let ttl_refresh_token : String = "RefreshToken"

///|
pub let ttl_session : String = "Session"

///|
/// A copy with one artifact's lifetime replaced. Upstream's `ttl` members are
/// functions; a deployment callback answers per artifact and this applies the
/// answer to the table the engine reads.
pub fn Ttl::override_artifact(
  self : Ttl,
  artifact : String,
  seconds : Int64,
) -> Ttl {
  let base = self
  let pick = fn(keep : Int64) -> Int64 {
    if seconds > 0L {
      seconds
    } else {
      keep
    }
  }
  {
    access_token: if artifact == "AccessToken" {
      pick(base.access_token)
    } else {
      base.access_token
    },
    authorization_code: if artifact == "AuthorizationCode" {
      pick(base.authorization_code)
    } else {
      base.authorization_code
    },
    backchannel_authentication_request: if artifact ==
      "BackchannelAuthenticationRequest" {
      pick(base.backchannel_authentication_request)
    } else {
      base.backchannel_authentication_request
    },
    client_credentials: if artifact == "ClientCredentials" {
      pick(base.client_credentials)
    } else {
      base.client_credentials
    },
    device_code: if artifact == "DeviceCode" {
      pick(base.device_code)
    } else {
      base.device_code
    },
    grant: if artifact == "Grant" {
      pick(base.grant)
    } else {
      base.grant
    },
    id_token: if artifact == "IdToken" {
      pick(base.id_token)
    } else {
      base.id_token
    },
    interaction: if artifact == "Interaction" {
      pick(base.interaction)
    } else {
      base.interaction
    },
    pre_authorized_code: if artifact == "PreAuthorizedCode" {
      pick(base.pre_authorized_code)
    } else {
      base.pre_authorized_code
    },
    refresh_token: if artifact == "RefreshToken" {
      pick(base.refresh_token)
    } else {
      base.refresh_token
    },
    session: if artifact == "Session" {
      pick(base.session)
    } else {
      base.session
    },
  }
}

///|
pub fn Ttl::access_token(self : Ttl) -> Int64 {
  self.access_token
}

///|
pub fn Ttl::authorization_code(self : Ttl) -> Int64 {
  self.authorization_code
}

///|
pub fn Ttl::backchannel_authentication_request(self : Ttl) -> Int64 {
  self.backchannel_authentication_request
}

///|
pub fn Ttl::client_credentials(self : Ttl) -> Int64 {
  self.client_credentials
}

///|
pub fn Ttl::device_code(self : Ttl) -> Int64 {
  self.device_code
}

///|
pub fn Ttl::grant(self : Ttl) -> Int64 {
  self.grant
}

///|
pub fn Ttl::id_token(self : Ttl) -> Int64 {
  self.id_token
}

///|
pub fn Ttl::interaction(self : Ttl) -> Int64 {
  self.interaction
}

///|
pub fn Ttl::pre_authorized_code(self : Ttl) -> Int64 {
  self.pre_authorized_code
}

///|
pub fn Ttl::refresh_token(self : Ttl) -> Int64 {
  self.refresh_token
}

///|
pub fn Ttl::session(self : Ttl) -> Int64 {
  self.session
}

///|
/// JSON form, for snapshots of the configuration and for the host's configuration file.
pub fn Ttl::to_json(self : Ttl) -> Json {
  {
    "access_token": Json::number(self.access_token.to_double()),
    "authorization_code": Json::number(self.authorization_code.to_double()),
    "backchannel_authentication_request": Json::number(
      self.backchannel_authentication_request.to_double(),
    ),
    "client_credentials": Json::number(self.client_credentials.to_double()),
    "device_code": Json::number(self.device_code.to_double()),
    "grant": Json::number(self.grant.to_double()),
    "id_token": Json::number(self.id_token.to_double()),
    "interaction": Json::number(self.interaction.to_double()),
    "pre_authorized_code": Json::number(self.pre_authorized_code.to_double()),
    "refresh_token": Json::number(self.refresh_token.to_double()),
    "session": Json::number(self.session.to_double()),
  }
}
