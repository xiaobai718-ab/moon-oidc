///|
/// A durable authorization decision, independent of the lifetime of any token.
/// This corresponds to provider.Grant, including granted and rejected scopes
/// and claims. Returned collections are copies, so callers must save changes.
pub struct ConsentGrant {
  id : String
  account_id : String
  client_id : String
  expires : Int64
  priv scopes : Array[String]
  priv claims : Array[String]
  priv resources : Map[String, Array[String]]
  priv rejected_scopes : Array[String]
  priv rejected_claims : Array[String]
  priv rejected_resources : Map[String, Array[String]]
  priv rar : Array[Json]
}

///|
fn append_unique(target : Array[String], values : Array[String]) -> Unit {
  for value in values {
    if !value.is_empty() && !target.contains(value) {
      target.push(value)
    }
  }
}

///|
fn scope_words(value : String) -> Array[String] {
  value.split(" ").collect().map(s => s.to_owned()).filter(s => !s.is_empty())
}

///|
pub fn ConsentGrant::add_oidc_scope(
  self : ConsentGrant,
  scope : String,
) -> Unit {
  append_unique(self.scopes, scope_words(scope))
}

///|
pub fn ConsentGrant::reject_oidc_scope(
  self : ConsentGrant,
  scope : String,
) -> Unit {
  append_unique(self.rejected_scopes, scope_words(scope))
}

///|
pub fn ConsentGrant::oidc_scopes(self : ConsentGrant) -> Array[String] {
  self.scopes.filter(scope => {
    scope == "openid" || !self.rejected_scopes.contains(scope)
  })
}

///|
pub fn ConsentGrant::rejected_oidc_scopes(self : ConsentGrant) -> Array[String] {
  self.rejected_scopes.copy()
}

///|
pub fn ConsentGrant::oidc_scopes_encountered(
  self : ConsentGrant,
) -> Array[String] {
  self.oidc_scopes() + self.rejected_scopes
}

///|
pub fn ConsentGrant::oidc_scopes_filtered(
  self : ConsentGrant,
  filter : Array[String],
) -> Array[String] {
  self.oidc_scopes().filter(value => filter.contains(value))
}

///|
pub fn ConsentGrant::add_oidc_claims(
  self : ConsentGrant,
  claims : Array[String],
) -> Unit {
  append_unique(self.claims, claims)
}

///|
pub fn ConsentGrant::reject_oidc_claims(
  self : ConsentGrant,
  claims : Array[String],
) -> Unit {
  append_unique(self.rejected_claims, claims)
}

///|
pub fn ConsentGrant::oidc_claims(self : ConsentGrant) -> Array[String] {
  self.claims.filter(claim => {
    ["sub", "sid", "auth_time", "acr", "amr", "iss"].contains(claim) ||
    !self.rejected_claims.contains(claim)
  })
}

///|
pub fn ConsentGrant::rejected_oidc_claims(self : ConsentGrant) -> Array[String] {
  self.rejected_claims.copy()
}

///|
pub fn ConsentGrant::oidc_claims_encountered(
  self : ConsentGrant,
) -> Array[String] {
  self.oidc_claims() + self.rejected_claims
}

///|
pub fn ConsentGrant::oidc_claims_filtered(
  self : ConsentGrant,
  filter : Array[String],
) -> Array[String] {
  self.oidc_claims().filter(value => filter.contains(value))
}

///|
pub fn ConsentGrant::add_resource_scope(
  self : ConsentGrant,
  resource : String,
  scope : String,
) -> Unit {
  let values = self.resources.get(resource).unwrap_or([])
  append_unique(values, scope_words(scope))
  self.resources[resource] = values
}

///|
pub fn ConsentGrant::reject_resource_scope(
  self : ConsentGrant,
  resource : String,
  scope : String,
) -> Unit {
  let values = self.rejected_resources.get(resource).unwrap_or([])
  append_unique(values, scope_words(scope))
  self.rejected_resources[resource] = values
}

///|
pub fn ConsentGrant::resource_scopes(
  self : ConsentGrant,
  resource : String,
) -> Array[String] {
  let rejected = self.rejected_resources.get(resource).unwrap_or([])
  self.resources.get(resource).unwrap_or([]).filter(s => !rejected.contains(s))
}

///|
pub fn ConsentGrant::rejected_resource_scopes(
  self : ConsentGrant,
  resource : String,
) -> Array[String] {
  self.rejected_resources.get(resource).unwrap_or([]).copy()
}

///|
pub fn ConsentGrant::resource_scopes_filtered(
  self : ConsentGrant,
  resource : String,
  filter : Array[String],
) -> Array[String] {
  self.resource_scopes(resource).filter(value => filter.contains(value))
}

///|
pub fn ConsentGrant::resource_scopes_encountered(
  self : ConsentGrant,
  resource : String,
) -> Array[String] {
  self.resource_scopes(resource) + self.rejected_resource_scopes(resource)
}

///|
pub fn ConsentGrant::add_rar(self : ConsentGrant, detail : Json) -> Unit {
  self.rar.push(detail)
}

///|
pub fn ConsentGrant::authorization_details(self : ConsentGrant) -> Array[Json] {
  self.rar.copy()
}

///|
pub fn AuthorizationServer::new_grant(
  self : AuthorizationServer,
  account_id : String,
  client_id : String,
) -> Result[ConsentGrant, OAuthError] {
  guard !account_id.is_empty() && self.provider.client(client_id) is Some(_) else {
    return Err(
      oauth_error(
        "invalid_request", "Grant requires an account and registered client",
      ),
    )
  }
  Ok({
    id: (self.random)(),
    account_id,
    client_id,
    expires: (self.clock)() + self.ttl_of("Grant"),
    scopes: [],
    claims: [],
    resources: Map([]),
    rejected_scopes: [],
    rejected_claims: [],
    rejected_resources: Map([]),
    rar: [],
  })
}

///|
fn resource_scopes_json(values : Map[String, Array[String]]) -> Json {
  let result : Map[String, Json] = Map([])
  for resource, scopes in values {
    if !scopes.is_empty() {
      result[resource] = Json::string(scopes.join(" "))
    }
  }
  Json::object(result)
}

///|
fn consent_grant_entry(grant : ConsentGrant) -> Json {
  {
    "id": Json::string(grant.id),
    "accountId": Json::string(grant.account_id),
    "clientId": Json::string(grant.client_id),
    "exp": Json::number(grant.expires.to_double()),
    "openid": {
      "scope": Json::string(grant.scopes.join(" ")),
      "claims": Json::array(grant.claims.map(Json::string)),
    },
    "resources": resource_scopes_json(grant.resources),
    "rejected": {
      "openid": {
        "scope": Json::string(grant.rejected_scopes.join(" ")),
        "claims": Json::array(grant.rejected_claims.map(Json::string)),
      },
      "resources": resource_scopes_json(grant.rejected_resources),
    },
    "rar": Json::array(grant.rar),
  }
}

///|
fn consent_grant_restore(record : Json) -> ConsentGrant? {
  guard record
    is {
      "id": String(id),
      "accountId": String(account_id),
      "clientId": String(client_id),
      "exp": Number(expires, ..),
      "openid": { "scope": String(scope), "claims": Array(claims), .. },
      "resources": Object(resources),
      "rejected": {
        "openid": {
          "scope": String(rejected_scope),
          "claims": Array(rejected_claims),
          ..
        },
        "resources": Object(rejected_resources),
        ..
      },
      "rar": Array(rar),
      ..
    } else {
    return None
  }
  let grant : ConsentGrant = {
    id,
    account_id,
    client_id,
    expires: expires.to_int64(),
    scopes: scope_words(scope),
    claims: [],
    resources: Map([]),
    rejected_scopes: scope_words(rejected_scope),
    rejected_claims: [],
    rejected_resources: Map([]),
    rar: rar.copy(),
  }
  for claim in claims {
    guard claim is String(claim) else { return None }
    grant.claims.push(claim)
  }
  for claim in rejected_claims {
    guard claim is String(claim) else { return None }
    grant.rejected_claims.push(claim)
  }
  for resource, scopes in resources {
    guard scopes is String(scopes) else { return None }
    grant.resources[resource] = scope_words(scopes)
  }
  for resource, scopes in rejected_resources {
    guard scopes is String(scopes) else { return None }
    grant.rejected_resources[resource] = scope_words(scopes)
  }
  Some(grant)
}

///|
pub fn AuthorizationServer::save_grant(
  self : AuthorizationServer,
  grant : ConsentGrant,
) -> Result[String, OAuthError] {
  guard grant.expires > (self.clock)() &&
    self.provider.client(grant.client_id) is Some(_) else {
    return Err(
      oauth_error(
        "invalid_request", "Grant is expired or its client no longer exists",
      ),
    )
  }
  if self.consent_grant(grant.id) is Some(existing) &&
    (
      existing.account_id != grant.account_id ||
      existing.client_id != grant.client_id
    ) {
    return Err(oauth_error("invalid_request", "Grant ownership cannot change"))
  }
  (self.store.put)(store_key("grant", grant.id), consent_grant_entry(grant))
  self.tell("grant.saved", data={
    "grant_id": Json::string(grant.id),
    "client_id": Json::string(grant.client_id),
    "subject": Json::string(grant.account_id),
  })
  Ok(grant.id)
}

///|
pub fn AuthorizationServer::consent_grant(
  self : AuthorizationServer,
  id : String,
) -> ConsentGrant? {
  match (self.store.get)(store_key("grant", id)) {
    Some(record) =>
      match consent_grant_restore(record) {
        Some(grant) if grant.expires > (self.clock)() => Some(grant)
        _ => None
      }
    None => None
  }
}

///|
fn AuthorizationServer::bind_grant(
  self : AuthorizationServer,
  kind : String,
  id : String,
  grant_id : String,
) -> Unit {
  (self.store.put)(
    store_key("grant_ref", kind + ":" + id),
    Json::string(grant_id),
  )
  if kind == "access" {
    (self.store.put)(store_key("family", id), Json::string(grant_id))
  }
}

///|
fn AuthorizationServer::bound_grant(
  self : AuthorizationServer,
  kind : String,
  id : String,
) -> String? {
  match (self.store.get)(store_key("grant_ref", kind + ":" + id)) {
    Some(String(grant_id)) => Some(grant_id)
    _ => None
  }
}

///|
fn AuthorizationServer::bound_grant_alive(
  self : AuthorizationServer,
  kind : String,
  id : String,
) -> Bool {
  match self.bound_grant(kind, id) {
    Some(id) => self.consent_grant(id) is Some(_)
    None => true
  }
}

///|
fn AuthorizationServer::apply_interaction_grant(
  self : AuthorizationServer,
  interaction : Interaction,
  result : InteractionResult,
  session_id : String?,
) -> Result[Unit, OAuthError] {
  let id = match result.consent_result {
    Some({ grant_id: Some(id), }) => id
    _ => return Ok(())
  }
  let grant = match self.consent_grant(id) {
    Some(grant) => grant
    None =>
      return Err(
        oauth_error("invalid_request", "Consent grant is expired or unknown"),
      )
  }
  let subject = match result.login {
    Some(login) => Some(login.account_id)
    None =>
      match result.subject {
        Some(_) => result.subject
        None =>
          match session_id {
            Some(sid) => self.session(sid).map(s => s.subject)
            None =>
              match interaction.session {
                Some(sid) => self.session(sid).map(s => s.subject)
                None => None
              }
          }
      }
  }
  guard subject == Some(grant.account_id) &&
    grant.client_id == interaction.request.client_id else {
    return Err(
      oauth_error(
        "invalid_request", "Consent grant does not belong to this account and client",
      ),
    )
  }
  let scopes = grant.oidc_scopes()
  for resource in interaction.request.resources {
    append_unique(scopes, grant.resource_scopes(resource))
  }
  let requested = interaction.request
  let claims = match requested.claims {
    Some(raw) =>
      match (@json.parse(raw) catch { _ => Json::null() }) {
        Object(fields) => {
          let filtered : Map[String, Json] = Map([])
          for name, value in fields {
            if value is Object(claims) &&
              (name == "id_token" || name == "userinfo") {
              let selected : Map[String, Json] = Map([])
              for claim, value in claims {
                if grant.oidc_claims().contains(claim) {
                  selected[claim] = value
                }
              }
              filtered[name] = Json::object(selected)
            } else {
              filtered[name] = value
            }
          }
          Some(Json::object(filtered).stringify())
        }
        _ => requested.claims
      }
    None => None
  }
  interaction.request = {
    ..requested,
    scopes: requested.scopes.filter(scope => scopes.contains(scope)),
    claims,
  }
  interaction.grant_id = Some(id)
  Ok(())
}
