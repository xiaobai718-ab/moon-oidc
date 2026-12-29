///|
/// Equivalent resource-server metadata returned by getResourceServerInfo.
/// Signing/encryption callbacks are host ports; the engine still controls the
/// audience, granted scope, expiry and durable token lifecycle.
pub struct ResourceServerInfo {
  audience : String
  scopes : Array[String]
  format : String
  ttl : Int64?
  format_jwt : ((Json) -> Result[String, OAuthError])?
}

///|
pub fn ResourceServerInfo::new(
  audience : String,
  scopes : Array[String],
  format~ : String = "opaque",
  ttl~ : Int64? = None,
  format_jwt~ : ((Json) -> Result[String, OAuthError])? = None,
) -> Result[ResourceServerInfo, String] {
  guard !audience.is_empty() &&
    ["jwt", "opaque"].contains(format) &&
    scopes.all(valid_scope_token) else {
    return Err("Invalid resource server metadata")
  }
  match ttl {
    Some(seconds) if seconds <= 0L =>
      return Err("Resource access token TTL must be positive")
    _ => ()
  }
  guard format == "jwt" || format_jwt is None else {
    return Err("JWT formatter requires jwt accessTokenFormat")
  }
  Ok({ audience, scopes: scopes.copy(), format, ttl, format_jwt, })
}

///|
pub(all) struct AccessTokenContext {
  client : Client
  subject : String
  scopes : Array[String]
  resources : Array[String]
  artifact : String
}

///|
pub type ResourceServerResolver = (String, Client) -> Result[
  ResourceServerInfo,
  OAuthError,
]

///|
pub type ExtraTokenClaims = (AccessTokenContext) -> Result[
  Map[String, Json],
  OAuthError,
]

///|
pub type DefaultResource = (Client, Array[String]?) -> Result[
  String?,
  OAuthError,
]

///|
pub type UseGrantedResource = (Client, Array[String], Array[String]) -> Bool

///|
fn Provider::select_token_resources(
  self : Provider,
  client_id : String,
  granted : Array[String],
  requested : Array[String],
  scopes : Array[String],
) -> Result[Array[String], OAuthError] {
  if !self.features().resource_indicators() {
    return Ok([])
  }
  let client = match self.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown resource client"))
  }
  let use_granted = match self.use_granted_resource {
    Some(policy) => policy(client, granted.copy(), scopes.copy())
    None => false
  }
  let candidates = if !requested.is_empty() {
    unique_resources(requested)
  } else if !self.features().userinfo() ||
    !scopes.contains("openid") ||
    use_granted {
    unique_resources(granted)
  } else {
    []
  }
  guard candidates.all(resource => granted.contains(resource)) else {
    return Err(oauth_error("invalid_target", "Resource was not authorized"))
  }
  if candidates.length() <= 1 {
    return Ok(candidates)
  }
  match self.default_resource {
    Some(select) =>
      match select(client, Some(candidates.copy())) {
        Ok(Some(resource)) if candidates.contains(resource) => Ok([resource])
        Err(error) => Err(error)
        _ =>
          Err(
            oauth_error("invalid_target", "Default resource is not authorized"),
          )
      }
    None =>
      Err(
        oauth_error(
          "invalid_target", "Only a single resource must be requested or resolved",
        ),
      )
  }
}

///|
pub fn Provider::resource_server_info(
  self : Provider,
  resource : String,
  client_id : String,
) -> Result[ResourceServerInfo, OAuthError] {
  let client = match self.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown resource client"))
  }
  match self.resource_server_resolver {
    Some(resolve) => resolve(resource, client)
    None => {
      guard self.accepts_resource(resource) else {
        return Err(oauth_error("invalid_target", "Unknown resource"))
      }
      Ok({
        audience: resource,
        scopes: client.scopes.copy(),
        format: self.formats().access_token(),
        ttl: None,
        format_jwt: None,
      })
    }
  }
}

///|
fn AuthorizationServer::issued_token_lifetime(
  self : AuthorizationServer,
  token : String,
) -> Int64 {
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) => (grant.expires - (self.clock)()).max(0L)
        None => 0L
      }
    None => 0L
  }
}

///|
fn AuthorizationServer::issued_token_scope(
  self : AuthorizationServer,
  token : String,
) -> String {
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) => grant.request.scopes.join(" ")
        None => ""
      }
    None => ""
  }
}
