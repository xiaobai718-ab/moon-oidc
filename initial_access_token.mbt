///|
/// RFC 7591 §3 Initial Access Token (upstream `lib/models/initial_access_token.js`).
/// The token value is the opaque `jti`; the stored record carries its lifetime
/// and optional registration policy names, which `find` validates against the
/// provider configuration just like upstream `validatePolicies`.
pub(all) struct InitialAccessToken {
  token : String
  policies : Array[String]?
  issued_at : Int64
  expires : Int64
}

///|
/// Upstream BaseToken default: an initial access token lives one hour.
pub let initial_access_token_lifetime : Int64 = 60L * 60L

///|
fn initial_access_token_data(token : InitialAccessToken) -> Map[String, Json] {
  let fields : Map[String, Json] = {
    "jti": Json::string(token.token),
    "kind": Json::string("InitialAccessToken"),
    "iat": Json::number(token.issued_at.to_double()),
    "exp": Json::number(token.expires.to_double()),
  }
  match token.policies {
    Some(policies) =>
      fields["policies"] = Json::array(policies.map(Json::string))
    None => ()
  }
  fields
}

///|
fn initial_access_token_entry(token : InitialAccessToken) -> Json {
  Json::object(initial_access_token_data(token))
}

///|
/// Record shape check used by snapshot restoration. Policy contents are left
/// to `find` so a tampered policy record surfaces on lookup, as upstream does.
fn valid_initial_access_token_record(json : Json) -> Bool {
  guard json is Object(fields) else { return false }
  let token = match fields.get("jti") {
    Some(String(value)) => value
    _ => return false
  }
  guard !token.is_empty() else { return false }
  match fields.get("kind") {
    None => ()
    Some(String(kind)) if kind == "InitialAccessToken" => ()
    _ => return false
  }
  match fields.get("iat") {
    Some(Number(_, ..)) => ()
    _ => return false
  }
  match fields.get("exp") {
    Some(Number(_, ..)) => ()
    _ => return false
  }
  true
}

///|
/// Store a new initial access token. `policies` must name configured policy
/// implementations; passing `Some([])` is refused like upstream
/// `validatePolicies`.
pub fn AuthorizationServer::save_initial_access_token(
  self : AuthorizationServer,
  policies~ : Array[String]? = None,
  ttl~ : Int64? = None,
) -> Result[InitialAccessToken, String] {
  match policies {
    Some(names) =>
      match self.provider.validate_registration_policies(names) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    None => ()
  }
  let now = (self.clock)()
  let lifetime = match ttl {
    Some(value) if value > 0L => value
    Some(_) => return Err("ttl must be a positive number of seconds")
    None => initial_access_token_lifetime
  }
  let token : InitialAccessToken = {
    token: (self.random)(),
    policies: match policies {
      Some(names) => Some(names.copy())
      None => None
    },
    issued_at: now,
    expires: now + lifetime,
  }
  (self.store.put)(
    store_key("initial_access", token.token),
    initial_access_token_entry(token),
  )
  self.tell("initial_access_token.saved", data=initial_access_token_data(token))
  Ok(token)
}

///|
/// Look up an initial access token by its opaque value. A missing or expired
/// record is `Ok(None)`; a stored record whose policies are no longer valid is
/// `Err`, matching upstream's `validatePolicies` throw inside `find`.
pub fn AuthorizationServer::find_initial_access_token(
  self : AuthorizationServer,
  token : String,
  ignore_expiration~ : Bool = false,
) -> Result[InitialAccessToken?, String] {
  let json = match (self.store.get)(store_key("initial_access", token)) {
    Some(record) => record
    None => return Ok(None)
  }
  let fields = match json {
    Object(fields) => fields
    _ => return Err("initial access token record is not an object")
  }
  guard valid_initial_access_token_record(json) else {
    return Err("malformed initial access token record")
  }
  let jti = match fields.get("jti") {
    Some(String(value)) => value
    _ => return Err("malformed initial access token record")
  }
  let issued_at = match fields.get("iat") {
    Some(Number(value, ..)) => value.to_int64()
    _ => return Err("malformed initial access token record")
  }
  let expires = match fields.get("exp") {
    Some(Number(value, ..)) => value.to_int64()
    _ => return Err("malformed initial access token record")
  }
  if !ignore_expiration && expires <= (self.clock)() {
    return Ok(None)
  }
  let policies : Array[String]? = match fields.get("policies") {
    None => None
    Some(Array(items)) => {
      let names : Array[String] = []
      for item in items {
        match item {
          String(name) => names.push(name)
          _ => return Err("policies must be strings")
        }
      }
      match self.provider.validate_registration_policies(names) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
      Some(names)
    }
    Some(_) => return Err("policies must be an array")
  }
  Ok(Some({ token: jti, policies, issued_at, expires, }))
}

///|
/// Remove an initial access token. Returns whether a record existed.
pub fn AuthorizationServer::destroy_initial_access_token(
  self : AuthorizationServer,
  token : String,
) -> Bool {
  let existed = (self.store.get)(store_key("initial_access", token)) is Some(_)
  if existed {
    (self.store.delete)(store_key("initial_access", token))
    self.tell("initial_access_token.destroyed", data={
      "jti": Json::string(token),
      "kind": Json::string("InitialAccessToken"),
    })
  }
  existed
}

///|
/// Every stored initial access token, read-only.
pub fn AuthorizationServer::list_initial_access_tokens(
  self : AuthorizationServer,
) -> Array[InitialAccessToken] {
  let tokens : Array[InitialAccessToken] = []
  for key in (self.store.list)("initial_access") {
    let value = match key.split(":").collect() {
      parts if parts.length() > 1 => parts[1:].join(":")
      _ => ""
    }
    match self.find_initial_access_token(value, ignore_expiration=true) {
      Ok(Some(token)) => tokens.push(token)
      _ => ()
    }
  }
  tokens.sort_by((a, b) => a.issued_at.compare(b.issued_at))
  tokens
}
