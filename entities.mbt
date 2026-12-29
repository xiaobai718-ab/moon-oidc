///|
/// Read-only entity views over persisted protocol state (upstream model classes
/// with provider getters). The engine keeps its internal records private; these
/// views expose the fields an operator or host needs for inspection.

///|
pub(all) struct AccessTokenEntity {
  token : String
  client_id : String
  subject : String
  auth_time : Int64
  expires : Int64
  sid : String?
  jkt : String?
  cert : String?
  act : Json?
  scopes : Array[String]
  resources : Array[String]
}

///|
pub(all) struct AuthorizationCodeEntity {
  code : String
  client_id : String
  redirect_uri : String
  subject : String
  auth_time : Int64
  expires : Int64
  sid : String?
  nonce : String?
  scopes : Array[String]
  resources : Array[String]
}

///|
pub(all) struct RefreshTokenEntity {
  token : String
  client_id : String
  subject : String
  auth_time : Int64
  expires : Int64
  sid : String?
  jkt : String?
  cert : String?
  scopes : Array[String]
  resources : Array[String]
  used : Bool
  family : String
}

///|
pub(all) struct GrantEntity {
  id : String
  client_id : String
  subject : String
  scopes : Array[String]
  resources : Array[String]
}

///|
pub fn AuthorizationServer::find_access_token(
  self : AuthorizationServer,
  token : String,
) -> AccessTokenEntity? {
  let grant = match (self.store.get)(store_key("access", token)) {
    Some(record) => grant_restore(record)
    None => None
  }
  match grant {
    Some(grant) =>
      Some({
        token,
        client_id: grant.request.client_id,
        subject: self.subject_for(grant.request.client_id, grant.subject),
        auth_time: grant.auth_time,
        expires: grant.expires,
        sid: grant.sid,
        jkt: grant.jkt,
        cert: grant.cert,
        act: grant.act,
        scopes: grant.request.scopes.copy(),
        resources: grant.request.resources.copy(),
      })
    None => None
  }
}

///|
pub fn AuthorizationServer::find_authorization_code(
  self : AuthorizationServer,
  code : String,
) -> AuthorizationCodeEntity? {
  let grant = match (self.store.get)(store_key("codes", code)) {
    Some(record) => grant_restore(record)
    None => None
  }
  match grant {
    Some(grant) =>
      Some({
        code,
        client_id: grant.request.client_id,
        redirect_uri: grant.request.redirect_uri,
        subject: self.subject_for(grant.request.client_id, grant.subject),
        auth_time: grant.auth_time,
        expires: grant.expires,
        sid: grant.sid,
        nonce: grant.request.nonce,
        scopes: grant.request.scopes.copy(),
        resources: grant.request.resources.copy(),
      })
    None => None
  }
}

///|
pub fn AuthorizationServer::find_refresh_token(
  self : AuthorizationServer,
  token : String,
) -> RefreshTokenEntity? {
  let grant = match (self.store.get)(store_key("refresh", token)) {
    Some(record) => refresh_restore(record)
    None => None
  }
  match grant {
    Some(grant) =>
      Some({
        token,
        client_id: grant.client_id,
        subject: self.subject_for(grant.client_id, grant.subject),
        auth_time: grant.auth_time,
        expires: grant.expires,
        sid: grant.sid,
        jkt: grant.jkt,
        cert: grant.cert,
        scopes: grant.scopes.copy(),
        resources: grant.resources.copy(),
        used: grant.used,
        family: grant.family,
      })
    None => None
  }
}

///|
pub fn AuthorizationServer::find_grant(
  self : AuthorizationServer,
  grant_id : String,
) -> GrantEntity? {
  if self.consent_grant(grant_id) is Some(grant) {
    return Some({
      id: grant.id,
      client_id: grant.client_id,
      subject: self.subject_for(grant.client_id, grant.account_id),
      scopes: grant.oidc_scopes(),
      resources: grant.resources.keys().collect(),
    })
  }
  for key in (self.store.list)("family") {
    match (self.store.get)(key) {
      Some(String(family)) if family == grant_id => {
        let token = key.split(":").collect()[1:].join(":")
        match (self.store.get)(store_key("access", token)) {
          Some(record) =>
            match grant_restore(record) {
              Some(grant) =>
                return Some({
                  id: grant_id,
                  client_id: grant.request.client_id,
                  subject: self.subject_for(
                    grant.request.client_id,
                    grant.subject,
                  ),
                  scopes: grant.request.scopes.copy(),
                  resources: grant.request.resources.copy(),
                })
              None => ()
            }
          None => ()
        }
      }
      _ => ()
    }
  }
  None
}

///|
/// Upstream exposes `provider.Client.find`; MoonOIDC's registry lookup is
/// `Provider::client` and this alias mirrors the model-class vocabulary.

///|
/// Every live grant family in the store as a read-only entity.
pub fn AuthorizationServer::list_grants(
  self : AuthorizationServer,
) -> Array[GrantEntity] {
  let families : Array[String] = []
  for key in (self.store.list)("grant") {
    let id = key.split(":").collect()[1:].join(":")
    if self.consent_grant(id) is Some(_) {
      families.push(id)
    }
  }
  for key in (self.store.list)("family") {
    match (self.store.get)(key) {
      Some(String(family)) =>
        if !families.contains(family) {
          families.push(family)
        }
      _ => ()
    }
  }
  let grants : Array[GrantEntity] = []
  for family in families {
    match self.find_grant(family) {
      Some(grant) => grants.push(grant)
      None => ()
    }
  }
  grants.sort_by((a, b) => a.id.compare(b.id))
  grants
}

///|
/// Revoke one grant family by its grant id (upstream `Grant#destroy` and its
/// cascade). Returns whether a matching grant existed.
pub fn AuthorizationServer::revoke_grant(
  self : AuthorizationServer,
  grant_id : String,
) -> Bool {
  guard self.find_grant(grant_id) is Some(_) else { return false }
  self.revoke_family(grant_id)
  true
}

///|
/// Revoke all tokens a client holds for one subject, used by the single-client
/// RP-initiated logout flow when the browser session stays alive.
pub fn AuthorizationServer::revoke_client_grants(
  self : AuthorizationServer,
  client_id : String,
  subject : String,
) -> Bool {
  let mut found = false
  let access_keys : Array[String] = []
  for key in (self.store.list)("access") {
    match (self.store.get)(key) {
      Some(record) =>
        match grant_restore(record) {
          Some(grant) =>
            if grant.request.client_id == client_id && grant.subject == subject {
              found = true
              access_keys.push(key)
            }
          None => ()
        }
      None => ()
    }
  }
  for key in access_keys {
    let token = key.split(":").collect()[1:].join(":")
    (self.store.delete)(key)
    (self.store.delete)(store_key("family", token))
  }
  let families : Array[String] = []
  for key in (self.store.list)("refresh") {
    match (self.store.get)(key) {
      Some(record) =>
        match refresh_restore(record) {
          Some(grant) =>
            if grant.client_id == client_id && grant.subject == subject {
              found = true
              if !families.contains(grant.family) {
                families.push(grant.family)
              }
            }
          None => ()
        }
      None => ()
    }
  }
  for family in families {
    self.revoke_family(family)
  }
  found
}

///|
/// Upstream exposes `provider.Client.find`; MoonOIDC's registry lookup is
/// `Provider::client` and this alias mirrors the model-class vocabulary.
pub fn Provider::find_client(self : Provider, client_id : String) -> Client? {
  self.client(client_id)
}

///|
/// Upstream `provider.Client.find`: the same registry lookup under the model
/// class vocabulary.
pub fn Client::find(provider : Provider, client_id : String) -> Client? {
  provider.client(client_id)
}

///|
/// Validate client metadata against this provider's deployment configuration.
/// This is the runtime counterpart of the checks `Provider::new` applies to
/// statically configured clients, exposed for hosts constructing a client at
/// runtime (upstream `provider.Client.validate`).
pub fn Provider::validate_client(
  self : Provider,
  client : Client,
) -> Result[Unit, String] {
  if !valid_client_auth(client) {
    return Err("invalid client authentication configuration")
  }
  if !self.client_auth_methods_config.contains(client.auth_method) {
    return Err("token_endpoint_auth_method is not supported")
  }
  if !client.jwks.all(valid_jwk) {
    return Err("invalid jwks")
  }
  if !valid_id_token_encryption(client, enabled=self.enabled_jwa) {
    return Err("invalid id_token encryption configuration")
  }
  if !valid_introspection_signing(client, enabled=self.enabled_jwa) {
    return Err("invalid introspection signing configuration")
  }
  if !valid_userinfo_response(client, enabled=self.enabled_jwa) {
    return Err("invalid userinfo response configuration")
  }
  match client.request_object_signing_alg {
    Some(alg) =>
      if !self.enabled_jwa.request_object_signing_alg_values().contains(alg) {
        return Err("unsupported request_object_signing_alg")
      }
    None => ()
  }
  match client.authorization_signed_response_alg {
    Some(alg) =>
      if !self.enabled_jwa.authorization_signing_alg_values().contains(alg) {
        return Err("unsupported authorization_signed_response_alg")
      }
    None => ()
  }
  if !valid_encrypted_response(
      client.authorization_encrypted_response_alg,
      client.authorization_encrypted_response_enc,
      client.jwks,
      client=Some(client),
    ) {
    return Err("invalid authorization encrypted response configuration")
  }
  if !client.default_acr_values.is_empty() &&
    !client.default_acr_values.all(value => self.acr_values.contains(value)) {
    return Err("default_acr_values are not configured acrValues")
  }
  if !client.post_logout_redirect_uris.all(uri => valid_redirect_uri(uri)) {
    return Err("invalid post_logout_redirect_uris")
  }
  if client.application_type != "web" && client.application_type != "native" {
    return Err("unsupported application_type")
  }
  if client.grant_types.is_empty() ||
    !client.grant_types.all(item => !item.is_empty()) {
    return Err("invalid grant_types")
  }
  if !client.response_modes.all(item => !item.is_empty()) {
    return Err("invalid response_modes")
  }
  match client.default_max_age {
    Some(value) =>
      if value < 0L {
        return Err("default_max_age must not be negative")
      }
    None => ()
  }
  Ok(())
}
