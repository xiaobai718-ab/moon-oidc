///|
/// Introspection answer for the authenticated client only. A token that belongs
/// to another client is reported inactive, so introspection cannot be used to
/// probe other clients' credentials.
pub fn AuthorizationServer::introspect(
  self : AuthorizationServer,
  token : String,
  client_id : String,
) -> Json {
  let now = (self.clock)()
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) =>
          if grant.expires > now &&
            self.bound_grant_alive("access", token) &&
            grant.request.client_id == client_id &&
            self.session_alive(grant.sid) {
            let response : Map[String, Json] = {
              "active": Json::boolean(true),
              "token_type": Json::string("Bearer"),
              "client_id": Json::string(client_id),
              "sub": Json::string(self.subject_for(client_id, grant.subject)),
              "scope": Json::string(grant.request.scopes.join(" ")),
              "exp": Json::number(grant.expires.to_double()),
              "iss": Json::string(self.provider.issuer),
            }
            if confirmation(grant.jkt, grant.cert) is Some(cnf) {
              response["cnf"] = cnf
            }
            if !grant.request.resources.is_empty() {
              response["aud"] = audience_claim(
                grant.request.resources,
                client_id,
              )
            }
            if grant.act is Some(act) {
              response["act"] = act
            }
            match record {
              Object(fields) => {
                if !grant.request.resources.is_empty() {
                  match fields.get("resource_audience") {
                    Some(value) => response["aud"] = value
                    None => ()
                  }
                }
                match fields.get("extra") {
                  Some(Object(extra)) =>
                    for name, value in extra {
                      if !response.contains(name) {
                        response[name] = value
                      }
                    }
                  _ => ()
                }
              }
              _ => ()
            }
            return Json::object(response)
          }
        None => ()
      }
    None => ()
  }
  match (self.store.get)(store_key("refresh", token)) {
    Some(record) =>
      match refresh_restore(record) {
        Some(grant) =>
          if !grant.used &&
            self.bound_grant_alive("refresh", token) &&
            grant.expires > now &&
            grant.client_id == client_id &&
            self.session_alive(grant.sid) {
            let response : Map[String, Json] = {
              "active": Json::boolean(true),
              "token_type": Json::string("refresh_token"),
              "client_id": Json::string(client_id),
              "sub": Json::string(self.subject_for(client_id, grant.subject)),
              "scope": Json::string(grant.scopes.join(" ")),
              "exp": Json::number(grant.expires.to_double()),
              "iss": Json::string(self.provider.issuer),
            }
            if confirmation(grant.jkt, grant.cert) is Some(cnf) {
              response["cnf"] = cnf
            }
            if !grant.resources.is_empty() {
              response["aud"] = audience_claim(grant.resources, client_id)
            }
            if grant.act is Some(act) {
              response["act"] = act
            }
            return Json::object(response)
          }
        None => ()
      }
    None => ()
  }
  { "active": Json::boolean(false) }
}

///|
/// What the UserInfo endpoint should send: the plain OIDC Core 5.3.2 object, or
/// a signed (and optionally encrypted) JWT when the client asked for one.
pub(all) enum UserInfoResponse {
  Plain(Json)
  Jwt(String)
}

///|
/// UserInfo answers come from the injected account adapter, filtered by the
/// scopes this access token was actually granted. An unknown subject is an
/// invalid token, never placeholder profile data.
pub fn AuthorizationServer::userinfo(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[Json, OAuthError] {
  match self.userinfo_claims(token, dpop_jkt~, mtls_cert~, scope~, claims~) {
    Ok((selected, _, _)) => Ok(Json::object(selected))
    Err(error) => Err(error)
  }
}

///|
/// The UserInfo answer in the response shape the client asked for. A client
/// with `userinfo_signed_response_alg` or `userinfo_encrypted_response_alg`
/// gets a JWT (OIDC Core 5.3.2); otherwise the plain JSON object comes back.
pub fn AuthorizationServer::userinfo_response(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[UserInfoResponse, OAuthError] {
  let (selected, expires, client_id) = match
    self.userinfo_claims(token, dpop_jkt~, mtls_cert~, scope~, claims~) {
    Ok(result) => result
    Err(error) => return Err(error)
  }
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Ok(Plain(Json::object(selected)))
  }
  let wants_jwt = self.provider.features().jwt_userinfo() &&
    (
      client.userinfo_signed_response_alg is Some(_) ||
      client.userinfo_encrypted_response_alg is Some(_)
    )
  if !wants_jwt {
    return Ok(Plain(Json::object(selected)))
  }
  let now = (self.clock)()
  let payload : Map[String, Json] = Map([])
  for name, value in selected {
    payload[name] = value
  }
  payload["iss"] = Json::string(self.provider.issuer)
  payload["aud"] = Json::string(client_id)
  payload["iat"] = Json::number(now.to_double())
  payload["exp"] = Json::number(expires.to_double())
  let signed = match
    self.sign_for_client(client_id, "userinfo", Json::object(payload)) {
    Ok(signed) => signed
    Err(error) => return Err(error)
  }
  let token = match client.userinfo_encrypted_response_alg {
    Some(alg) =>
      match
        self.encrypt_jwt_for_client(
          client,
          signed,
          alg,
          client.userinfo_encrypted_response_enc,
          client_id,
        ) {
        Ok(token) => token
        Err(error) => return Err(error)
      }
    None => signed
  }
  Ok(Jwt(token))
}

///|
/// Shared UserInfo validation and claim selection; the response shape is decided
/// by the public wrappers above.
fn AuthorizationServer::userinfo_claims(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[(Map[String, Json], Int64, String), OAuthError] {
  let granted = match (self.store.get)(store_key("access", token)) {
    Some(record) => grant_restore(record)
    None => None
  }
  guard granted is Some(grant) && grant.expires > (self.clock)() else {
    return Err(oauth_error("invalid_token", "Invalid or expired access token"))
  }
  // A session-bound token dies with the browser session that earned it.
  guard self.session_alive(grant.sid) else {
    return Err(
      oauth_error(
        "invalid_token", "The browser session that earned this token has ended",
      ),
    )
  }
  if grant.jkt is Some(expected) && dpop_jkt != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching DPoP proof is required"),
    )
  }
  if grant.cert is Some(expected) &&
    self.bound_cert(mtls_cert) != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching client certificate is required"),
    )
  }
  // OIDC Core 5.3.1: UserInfo is a protected resource of the identity layer,
  // so only a token issued with the `openid` scope may reach it.
  // RFC 8707: a token minted for a resource server is not an identity token,
  // so it cannot be used at UserInfo whatever its scopes say.
  guard grant.request.resources.is_empty() else {
    return Err(
      oauth_error(
        "invalid_token", "Token audience prevents accessing the userinfo endpoint",
      ),
    )
  }
  guard grant.request.scopes.contains("openid") else {
    return Err(
      oauth_error(
        "insufficient_scope", "Access token is missing the openid scope",
      ),
    )
  }
  // OIDC Core 5.3.1: a caller may narrow the answer with `scope`. Asking for
  // something the token was not granted is an error, never a silent partial
  // answer, so the client learns its token is too narrow.
  let requested = match scope {
    Some(raw) => {
      let parts : Array[String] = []
      for part in raw.split(" ") {
        if part.length() == 0 {
          continue
        }
        let value = part.to_owned()
        guard valid_scope_token(value) else {
          return Err(
            oauth_error("invalid_request", "scope contains invalid characters"),
          )
        }
        parts.push(value)
      }
      guard !parts.is_empty() else {
        return Err(oauth_error("invalid_request", "scope must not be empty"))
      }
      parts
    }
    None => grant.request.scopes.copy()
  }
  let missing = requested.filter(item => !grant.request.scopes.contains(item))
  guard missing.is_empty() else {
    return Err(
      oauth_error(
        "insufficient_scope",
        "Access token is missing the requested scope: " + missing.join(" "),
      ),
    )
  }
  // OIDC Core 5.5: the caller may name the claims it wants. The parameter is parsed by the
  // same code the authorization request uses, so both endpoints accept and refuse the same
  // documents; only the `userinfo` member shapes this answer, and `sub` always comes back.
  let wanted = match claims {
    Some(raw) =>
      match parse_claims_parameter(raw) {
        Ok(parsed) => parsed.userinfo
        Err(error) => return Err(error)
      }
    None => []
  }
  match
    self.available_claims(
      grant.subject,
      requested,
      purpose="userinfo",
      client_id=Some(grant.request.client_id),
      token=Some(token),
      requested=grant.request.claims,
    ) {
    Some(available) =>
      match select_claims(available, wanted) {
        Ok(selected) => {
          // OIDC Core 8: a pairwise client always sees its pairwise `sub`.
          selected["sub"] = Json::string(
            self.subject_for(grant.request.client_id, grant.subject),
          )
          Ok((selected, grant.expires, grant.request.client_id))
        }
        Err(error) => Err(error)
      }
    None =>
      Err(
        oauth_error(
          "invalid_token", "The account for this token is unavailable",
        ),
      )
  }
}

///|
///
fn AuthorizationServer::cleanup(self : AuthorizationServer) -> Unit {
  let now = (self.clock)()
  for key in (self.store.list)("interaction") {
    match (self.store.get)(key) {
      Some(record) =>
        match interaction_restore(record) {
          Some((id, interaction)) if interaction.expires <= now =>
            self.remove_interaction(id)
          None => (self.store.delete)(key)
          _ => ()
        }
      None => ()
    }
  }
  for key in (self.store.list)("codes") {
    match (self.store.get)(key) {
      Some(record) =>
        match grant_restore(record) {
          Some(grant) =>
            if grant.expires <= now {
              (self.store.delete)(key)
              self.tell("authorization_code.destroyed", data={
                "client_id": Json::string(grant.request.client_id),
                "subject": Json::string(grant.subject),
              })
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("access") {
    match (self.store.get)(key) {
      Some(record) =>
        match grant_restore(record) {
          Some(grant) =>
            if grant.expires <= now {
              (self.store.delete)(key)
              self.tell("access_token.destroyed", data={
                "client_id": Json::string(grant.request.client_id),
              })
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("used") {
    match (self.store.get)(key) {
      Some(String(token)) =>
        if !self.store.has(store_key("access", token)) {
          (self.store.delete)(key)
        }
      _ => ()
    }
  }
  for key in (self.store.list)("refresh") {
    match (self.store.get)(key) {
      Some(record) =>
        match refresh_restore(record) {
          Some(grant) =>
            if grant.expires <= now && !grant.used {
              (self.store.delete)(key)
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("session") {
    match (self.store.get)(key) {
      Some(json) =>
        match session_restore(json) {
          Some(session) =>
            if session.expires <= now {
              (self.store.delete)(key)
              self.session_remove_indexes(session.uid)
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("session_uid") {
    match (self.store.get)(key) {
      Some(String(sid)) =>
        if self.session(sid) is None {
          (self.store.delete)(key)
        }
      _ => (self.store.delete)(key)
    }
  }
  for key in (self.store.list)("session_alias") {
    match (self.store.get)(key) {
      Some(String(uid)) =>
        if (self.store.get)(store_key("session_uid", uid)) is None {
          (self.store.delete)(key)
        }
      _ => (self.store.delete)(key)
    }
  }
  self.cleanup_device()
  self.cleanup_par()
}

///|
pub fn pkce_challenge(verifier : String) -> String {
  @base64.encode(
    @sha2.hash(@utf8.encode(verifier), kind=Sha256),
    padding=false,
    url_safe=true,
  )
}

///|
fn valid_verifier(s : String) -> Bool {
  s.length() >= 43 &&
  s.length() <= 128 &&
  s
  .iter()
  .all(c => {
    (c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c == '-' ||
    c == '.' ||
    c == '_' ||
    c == '~'
  })
}

///|
/// Encode UTF-8 bytes, not Unicode code points.
pub fn form_encode(s : String) -> String {
  let out = StringBuilder()
  let hex = "0123456789ABCDEF"
  for b in @utf8.encode(s) {
    let n = b.to_int()
    if (n >= 65 && n <= 90) ||
      (n >= 97 && n <= 122) ||
      (n >= 48 && n <= 57) ||
      [45, 46, 95, 126].contains(n) {
      out.write_char(n.unsafe_to_char())
    } else {
      out.write_char('%')
      out.write_char(hex[n >> 4].to_int().unsafe_to_char())
      out.write_char(hex[n & 15].to_int().unsafe_to_char())
    }
  }
  out.to_string()
}

///|
/// OIDC Core 3.1.2.1: `max_age` requires active re-authentication once the
/// session's `auth_time` is older than the requested lifetime.
fn auth_too_old(auth_time : Int64, max_age : Int64?, now : Int64) -> Bool {
  match max_age {
    Some(max_age) => now - auth_time > max_age
    None => false
  }
}

///|
/// The `cnf` claim members a token is bound by, if any. Both sender constraints
/// share this member: DPoP keys (RFC 9449) and certificate thumbprints
/// (RFC 8705 §3.1).
fn confirmation(jkt : String?, cert : String?) -> Json? {
  let cnf : Map[String, Json] = Map([])
  if jkt is Some(jkt) {
    cnf["jkt"] = Json::string(jkt)
  }
  if cert is Some(cert) {
    cnf["x5t#S256"] = Json::string(cert)
  }
  if cnf.is_empty() {
    None
  } else {
    Some(Json::object(cnf))
  }
}

///|
/// The client that owns a live access token, for host-level policy decisions such as
/// the default client-based CORS rule on UserInfo. The caller has already validated
/// the token through `userinfo`; this only names the grant's client.
pub fn AuthorizationServer::access_token_client_id(
  self : AuthorizationServer,
  token : String,
) -> String? {
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) if grant.expires > (self.clock)() &&
          self.session_alive(grant.sid) => Some(grant.request.client_id)
        _ => None
      }
    None => None
  }
}

///|
/// Read an optional JSON string array field used by persisted grant records.
fn read_optional_string_array(
  json : Json,
  name : String,
) -> Result[Array[String]?, String] {
  match json {
    Object(fields) =>
      match fields.get(name) {
        None => Ok(None)
        Some(Array(items)) => {
          let out : Array[String] = []
          for item in items {
            guard item is String(value) else { return Err("malformed " + name) }
            out.push(value)
          }
          Ok(Some(out))
        }
        Some(_) => Err("malformed " + name)
      }
    _ => Ok(None)
  }
}
