///|
/// Async UserInfo claim selection: same validation and filtering as the
/// synchronous path, but account claims are awaited through the async account
/// adapter when configured.
async fn AuthorizationServer::userinfo_claims_async(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[(Map[String, Json], Int64, String), OAuthError] noraise {
  let granted = match self.authority_access_grant(token) {
    Ok(grant) => grant
    Err(reason) => return Err(oauth_error("server_error", reason))
  }
  guard granted is Some(grant) && grant.expires > (self.clock)() else {
    return Err(oauth_error("invalid_token", "Invalid or expired access token"))
  }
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
  let wanted = match claims {
    Some(raw) =>
      match parse_claims_parameter(raw) {
        Ok(parsed) => parsed.userinfo
        Err(error) => return Err(error)
      }
    None => []
  }
  let available = match
    self.available_claims_async(
      grant.subject,
      requested,
      purpose="userinfo",
      client_id=Some(grant.request.client_id),
      token=Some(token),
      requested=grant.request.claims,
    ) {
    Ok(Some(available)) => available
    Ok(None) =>
      return Err(
        oauth_error(
          "invalid_token", "The account for this token is unavailable",
        ),
      )
    Err(reason) => return Err(oauth_error("server_error", reason))
  }
  match select_claims(available, wanted) {
    Ok(selected) => {
      selected["sub"] = Json::string(
        self.subject_for(grant.request.client_id, grant.subject),
      )
      Ok((selected, grant.expires, grant.request.client_id))
    }
    Err(error) => Err(error)
  }
}

///|
/// Async response shaping for UserInfo (signed/encrypted JWT or plain JSON).
pub async fn AuthorizationServer::userinfo_response_async(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[UserInfoResponse, OAuthError] noraise {
  let (selected, expires, client_id) = match
    self.userinfo_claims_async(token, dpop_jkt~, mtls_cert~, scope~, claims~) {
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
pub async fn AuthorizationServer::userinfo_async(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[Json, OAuthError] noraise {
  match
    self.userinfo_claims_async(token, dpop_jkt~, mtls_cert~, scope~, claims~) {
    Ok((selected, _, _)) => Ok(Json::object(selected))
    Err(error) => Err(error)
  }
}

///|
pub fn account_claims_context_key(context : AccountClaimsContext) -> String {
  let requested = match context.requested {
    Some(value) => value.stringify()
    None => ""
  }
  let client = match context.client_id {
    Some(value) => value
    None => ""
  }
  let token = match context.token {
    Some(value) => value
    None => ""
  }
  context.subject +
  "|" +
  context.purpose +
  "|" +
  client +
  "|" +
  token +
  "|" +
  context.scopes.join(" ") +
  "|" +
  requested +
  "|" +
  context.rejected.join(" ")
}

///|
/// Pre-resolve account claims for a request context through the async account
/// adapter and cache the raw claim map so the synchronous token/ID-Token builder
/// consumes the awaited claims without opening a second account lookup.
pub async fn AuthorizationServer::prefetch_account_claims_async(
  self : AuthorizationServer,
  subject : String,
  scopes : Array[String],
  purpose~ : String = "id_token",
  client_id~ : String? = None,
  token~ : String? = None,
  requested~ : String? = None,
  rejected~ : Array[String] = [],
  grant_id~ : String? = None,
) -> Result[Unit, String] noraise {
  let context = self.available_claims_context(
    subject,
    scopes,
    purpose~,
    client_id~,
    token~,
    requested~,
    rejected~,
    grant_id~,
  )
  let key = account_claims_context_key(context)
  match self.accounts.resolve_claims_async(context) {
    Ok(Some(all)) => {
      self.async_claims_cache[key] = CachedClaimsFound(all)
      Ok(())
    }
    Ok(None) => {
      self.async_claims_cache[key] = CachedClaimsMissing
      Ok(())
    }
    Err(reason) => Err(reason)
  }
}

///|
/// Clear prefetched account claims after a token request completes.
pub fn AuthorizationServer::clear_account_claims_cache(
  self : AuthorizationServer,
) -> Unit {
  self.async_claims_cache.clear()
}

///|
/// Prefetch the ID Token account claims for a consumed authorization-code
/// ticket before the synchronous redeem phase runs.
pub async fn AuthorizationServer::prefetch_code_claims_async(
  self : AuthorizationServer,
  ticket : CodeTicket,
) -> Result[Unit, String] noraise {
  let grant_id = self.bound_grant("codes", ticket.code)
  self.prefetch_account_claims_async(
    ticket.subject,
    ticket.scopes,
    client_id=Some(ticket.client_id),
    requested=ticket.claims,
    grant_id~,
  )
}

///|
/// Prefetch the ID Token account claims for a refresh token before the
/// synchronous refresh phase runs (using the token record's stored scopes).
pub async fn AuthorizationServer::prefetch_refresh_claims_async(
  self : AuthorizationServer,
  refresh_token : String,
) -> Result[Unit, String] noraise {
  let record = match (self.store.get)(store_key("refresh", refresh_token)) {
    Some(record) => record
    None => return Ok(())
  }
  let grant = match refresh_restore(record) {
    Some(grant) => grant
    None => return Ok(())
  }
  let grant_id = self.bound_grant("refresh", refresh_token)
  self.prefetch_account_claims_async(
    grant.subject,
    grant.scopes.copy(),
    client_id=Some(grant.client_id),
    requested=grant.claims,
    grant_id~,
  )
}

///|
/// Prefetch the ID Token claims for an approved device authorization record.
pub async fn AuthorizationServer::prefetch_device_claims_async(
  self : AuthorizationServer,
  device_code : String,
) -> Result[Unit, String] noraise {
  match self.adapter_for(adapter_model_device_code) {
    Some(adapter) => {
      let found = (adapter.find)(device_code) catch {
        _ => return Err("device code adapter failed")
      }
      match found {
        Err(reason) => return Err(reason)
        Ok(None) => {
          self.purge_local_device(device_code)
          return Ok(())
        }
        Ok(Some(payload)) =>
          if adapter_payload_consumed(payload) {
            self.purge_local_device(device_code)
            return Ok(())
          } else if !self.hydrate_local_device(device_code, payload) {
            self.purge_local_device(device_code)
            return Ok(())
          }
      }
    }
    None => ()
  }
  let record = match (self.store.get)(device_key(device_code)) {
    Some(record) => record
    None => return Ok(())
  }
  let grant = match device_restore(record) {
    Some(grant) => grant
    None => return Ok(())
  }
  let subject = match grant.subject {
    Some(subject) => subject
    None => return Ok(())
  }
  self.prefetch_account_claims_async(
    subject,
    grant.scopes.copy(),
    client_id=Some(grant.client_id),
  )
}

///|
/// Prefetch the ID Token claims for an approved CIBA request record.
pub async fn AuthorizationServer::prefetch_ciba_claims_async(
  self : AuthorizationServer,
  auth_req_id : String,
) -> Result[Unit, String] noraise {
  match self.adapter_for(adapter_model_backchannel_authentication_request) {
    Some(adapter) => {
      let found = (adapter.find)(auth_req_id) catch {
        _ => return Err("backchannel request adapter failed")
      }
      match found {
        Err(reason) => return Err(reason)
        Ok(None) => {
          (self.store.delete)(ciba_key(auth_req_id))
          return Ok(())
        }
        Ok(Some(payload)) =>
          if adapter_payload_consumed(payload) ||
            !self.hydrate_local_ciba(auth_req_id, payload) {
            (self.store.delete)(ciba_key(auth_req_id))
            return Ok(())
          }
      }
    }
    None => ()
  }
  let record = match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) => record
    None => return Ok(())
  }
  let request = match ciba_restore(record) {
    Some(request) => request
    None => return Ok(())
  }
  let subject = match request.subject {
    Some(subject) => subject
    None => return Ok(())
  }
  let scopes = if request.approved_scopes.is_empty() {
    request.scopes.copy()
  } else {
    request.approved_scopes.copy()
  }
  self.prefetch_account_claims_async(
    subject,
    scopes,
    client_id=Some(request.client_id),
  )
}
