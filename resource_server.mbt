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
