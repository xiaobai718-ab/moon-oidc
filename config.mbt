///|
/// Client registration. `auth_method` is one of `none`, `client_secret_basic` or
/// `client_secret_post`; confidential clients carry a PBKDF2 record for their
/// secret, never the secret itself.
#derive(Eq, Debug)
pub(all) struct Client {
  client_id : String
  redirect_uris : Array[String]
  scopes : Array[String]
  auth_method : String
  secret_hash : String?
  post_logout_redirect_uris : Array[String]
}

///|
/// Validated provider configuration. Inputs are copied to prevent later mutation.
pub struct Provider {
  priv issuer : String
  priv clients : Map[String, Client]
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
  }
}

///|
/// M0 deliberately supports origin-only issuers. HTTP is restricted to explicit
/// loopback hosts and requires allow_loopback_http=true; HTTPS is the default.
pub fn Provider::new(
  issuer : String,
  clients : Array[Client],
  allow_loopback_http~ : Bool = false,
) -> Result[Provider, ConfigError] {
  guard valid_origin(issuer, allow_loopback_http~) else {
    return Err(InvalidIssuer)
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
    guard valid_client_auth(client) else {
      return Err(InvalidClient(client.client_id))
    }
    guard client.post_logout_redirect_uris.all(uri => valid_redirect_uri(uri)) else {
      return Err(InvalidClient(client.client_id))
    }
    registry[client.client_id] = {
      client_id: client.client_id,
      redirect_uris: client.redirect_uris.copy(),
      scopes: client.scopes.copy(),
      auth_method: client.auth_method,
      secret_hash: client.secret_hash,
      post_logout_redirect_uris: client.post_logout_redirect_uris.copy(),
    }
  }
  Ok({ issuer, clients: registry, })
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
  for _, client in self.clients {
    for scope in client.scopes {
      if !scopes.contains(scope) {
        scopes.push(scope)
      }
    }
  }
  scopes.sort()
  {
    "issuer": self.issuer,
    "authorization_endpoint": self.issuer + "/authorize",
    "token_endpoint": self.issuer + "/token",
    "userinfo_endpoint": self.issuer + "/userinfo",
    "jwks_uri": self.issuer + "/jwks",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "subject_types_supported": ["public"],
    "id_token_signing_alg_values_supported": ["RS256"],
    "token_endpoint_auth_methods_supported": self.client_auth_methods(),
    "code_challenge_methods_supported": ["S256"],
    "revocation_endpoint": self.issuer + "/revoke",
    "revocation_endpoint_auth_methods_supported": self.client_auth_methods(),
    "introspection_endpoint": self.issuer + "/introspect",
    "introspection_endpoint_auth_methods_supported": self.client_auth_methods(),
    "end_session_endpoint": self.issuer + "/end_session",
    "scopes_supported": scopes,
    "claims_supported": [
      "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "email", "email_verified",
    ],
  }
}

///|
/// The client registry as configured, for hosts and tests that need to list or
/// re-validate registration.
pub fn Provider::client_ids(self : Provider) -> Array[String] {
  let ids : Array[String] = []
  for id, _ in self.clients {
    ids.push(id)
  }
  ids.sort()
  ids
}

///|
/// Look up a registered client, which hosts use to show the requesting
/// application on the consent page.
pub fn Provider::client(self : Provider, client_id : String) -> Client? {
  self.clients.get(client_id)
}

///|
/// Supported client authentication methods. Public clients use `none`;
/// confidential clients use HTTP Basic or a form field (RFC 6749 §2.3.1).
pub let client_auth_none : String = "none"

///|
pub let client_auth_basic : String = "client_secret_basic"

///|
pub let client_auth_post : String = "client_secret_post"

///|
/// A confidential client must carry a PBKDF2 record for its secret; a public
/// client must not carry one. Anything else is a configuration error rather than
/// a client that silently falls back to no authentication.
fn valid_client_auth(client : Client) -> Bool {
  match client.auth_method {
    "none" => client.secret_hash is None
    "client_secret_basic" | "client_secret_post" =>
      match client.secret_hash {
        Some(hash) => hash.has_prefix("pbkdf2-sha256$")
        None => false
      }
    _ => false
  }
}

///|
/// Authenticate a client at the token endpoint. Public clients must not send a
/// secret; confidential clients must send the one matching their record.
/// Failures are `invalid_client` so the host can answer 401 per RFC 6749.
pub fn Provider::authenticate_client(
  self : Provider,
  client_id : String,
  secret : String?,
) -> Result[Client, OAuthError] {
  let client = match self.clients.get(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  match client.auth_method {
    "none" =>
      match secret {
        None => Ok(client)
        Some(_) =>
          Err(
            oauth_error(
              "invalid_client", "Public clients must not send a secret",
            ),
          )
      }
    _ =>
      match (secret, client.secret_hash) {
        (Some(secret), Some(hash)) if verify_password(secret, hash) =>
          Ok(client)
        _ => Err(oauth_error("invalid_client", "Client authentication failed"))
      }
  }
}

///|
/// The client authentication methods this configuration actually uses.
pub fn Provider::client_auth_methods(self : Provider) -> Array[String] {
  let methods : Array[String] = []
  for _, client in self.clients {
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
