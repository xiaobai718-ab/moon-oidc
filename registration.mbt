///|
/// A parsed dynamic client registration: the runtime client plus the normalized
/// metadata returned by the management endpoint.
pub(all) struct ClientRegistration {
  client : Client
  metadata : Json
}

///|
/// Stored alongside a dynamically registered client so management requests can
/// authenticate with the registration access token and read the metadata.
priv struct DynamicClientRecord {
  client : Client
  metadata : Json
  token_hash : String
  policies : Array[String]
}

///|
fn jwk_entry(jwk : Jwk) -> Json {
  {
    "kty": Json::string("RSA"),
    "kid": Json::string(jwk.kid),
    "n": Json::string(jwk.n),
    "e": Json::string(jwk.e),
  }
}

///|
fn jwk_restore(json : Json) -> Jwk? {
  guard json is { "kid": String(kid), "n": String(n), "e": String(e), .. } else {
    return None
  }
  guard valid_jwk({ kid, n, e, }) else { return None }
  Some({ kid, n, e, })
}

///|
fn client_entry(client : Client) -> Json {
  let fields : Map[String, Json] = {
    "client_id": Json::string(client.client_id),
    "application_type": Json::string(client.application_type),
    "grant_types": Json::array(client.grant_types.map(Json::string)),
    "redirect_uris": Json::array(client.redirect_uris.map(Json::string)),
    "scopes": Json::array(client.scopes.map(Json::string)),
    "response_types": Json::array(client.response_types.map(Json::string)),
    "subject_type": Json::string(client.subject_type),
    "auth_method": Json::string(client.auth_method),
    "jwks": Json::array(client.jwks.map(jwk_entry)),
    "jose_keys": Json::array(client.jose.keys),
    "id_token_signed_response_alg": Json::string(client.jose.id_token_alg()),
    "post_logout_redirect_uris": Json::array(
      client.post_logout_redirect_uris.map(Json::string),
    ),
  }
  if client.client_name is Some(name) {
    fields["client_name"] = Json::string(name)
  }
  if !client.response_modes.is_empty() {
    fields["response_modes"] = Json::array(
      client.response_modes.map(Json::string),
    )
  }
  if client.default_max_age is Some(max_age) {
    fields["default_max_age"] = Json::number(max_age.to_double())
  }
  if client.sector_identifier_uri is Some(uri) {
    fields["sector_identifier_uri"] = Json::string(uri)
  }
  if client.sector_identifier is Some(sector) {
    fields["sector_identifier"] = Json::string(sector)
  }
  if client.secret_hash is Some(secret_hash) {
    fields["secret_hash"] = Json::string(secret_hash)
  }
  if client.jose.auth_alg() is Some(alg) {
    fields["token_endpoint_auth_signing_alg"] = Json::string(alg)
  }
  if client.jwt_secret is Some(jwt_secret) {
    fields["jwt_secret"] = Json::string(jwt_secret)
  }
  if client.ciba.delivery_mode is Some(mode) {
    fields["backchannel_token_delivery_mode"] = Json::string(mode)
  }
  fields["backchannel_user_code_parameter"] = Json::boolean(
    client.ciba.user_code_parameter,
  )
  if client.ciba.request_signing_alg is Some(alg) {
    fields["backchannel_authentication_request_signing_alg"] = Json::string(alg)
  }
  if client.tls_subject_selector is Some((property, value)) {
    fields[property] = Json::string(value)
  }
  if client.tls_client_subject is Some(subject) {
    fields["tls_client_subject"] = Json::string(subject)
  }
  if client.backchannel_logout_uri is Some(uri) {
    fields["backchannel_logout_uri"] = Json::string(uri)
  }
  if client.client_notification_endpoint is Some(uri) {
    fields["client_notification_endpoint"] = Json::string(uri)
  }
  // The response-shape choices a client registered must survive the store round trip;
  // dropping them here would silently serve the default shape to a client that asked for
  // something else.
  if client.id_token_encrypted_response_alg is Some(alg) {
    fields["id_token_encrypted_response_alg"] = Json::string(alg)
  }
  if client.id_token_encrypted_response_enc is Some(enc) {
    fields["id_token_encrypted_response_enc"] = Json::string(enc)
  }
  if client.introspection_signed_response_alg is Some(alg) {
    fields["introspection_signed_response_alg"] = Json::string(alg)
  }
  if client.userinfo_signed_response_alg is Some(alg) {
    fields["userinfo_signed_response_alg"] = Json::string(alg)
  }
  if client.userinfo_encrypted_response_alg is Some(alg) {
    fields["userinfo_encrypted_response_alg"] = Json::string(alg)
  }
  if client.userinfo_encrypted_response_enc is Some(enc) {
    fields["userinfo_encrypted_response_enc"] = Json::string(enc)
  }
  if client.introspection_encrypted_response_alg is Some(alg) {
    fields["introspection_encrypted_response_alg"] = Json::string(alg)
  }
  if client.introspection_encrypted_response_enc is Some(enc) {
    fields["introspection_encrypted_response_enc"] = Json::string(enc)
  }
  if client.authorization_signed_response_alg is Some(alg) {
    fields["authorization_signed_response_alg"] = Json::string(alg)
  }
  if client.authorization_encrypted_response_alg is Some(alg) {
    fields["authorization_encrypted_response_alg"] = Json::string(alg)
  }
  if client.authorization_encrypted_response_enc is Some(enc) {
    fields["authorization_encrypted_response_enc"] = Json::string(enc)
  }
  if client.request_object_signing_alg is Some(alg) {
    fields["request_object_signing_alg"] = Json::string(alg)
  }
  if client.require_signed_request_object {
    fields["require_signed_request_object"] = Json::boolean(true)
  }
  if client.require_pushed_authorization_requests {
    fields["require_pushed_authorization_requests"] = Json::boolean(true)
  }
  if client.request_object_encryption_alg is Some(alg) {
    fields["request_object_encryption_alg"] = Json::string(alg)
  }
  if client.request_object_encryption_enc is Some(enc) {
    fields["request_object_encryption_enc"] = Json::string(enc)
  }
  if client.dpop_bound_access_tokens {
    fields["dpop_bound_access_tokens"] = Json::boolean(true)
  }
  if client.tls_client_certificate_bound_access_tokens {
    fields["tls_client_certificate_bound_access_tokens"] = Json::boolean(true)
  }
  if !client.default_acr_values.is_empty() {
    fields["default_acr_values"] = Json::array(
      client.default_acr_values.map(Json::string),
    )
  }
  if client.require_auth_time {
    fields["require_auth_time"] = Json::boolean(true)
  }
  // Deployment-defined metadata (upstream extraClientMetadata) survives the
  // store round trip like any other client field.
  if !client.extra_metadata.is_empty() {
    fields["extra_metadata"] = Json::object(client.extra_metadata)
  }
  Json::object(fields)
}

///|
fn string_array(items : Array[Json]) -> Array[String]? {
  let out : Array[String] = []
  for item in items {
    guard item is String(value) else { return None }
    out.push(value)
  }
  Some(out)
}

///|
fn optional_string_field(json : Json, name : String) -> String? {
  match json {
    Object(fields) =>
      match fields.get(name) {
        Some(String(value)) => Some(value)
        _ => None
      }
    _ => None
  }
}

///|
fn optional_object_field(json : Json, name : String) -> Map[String, Json] {
  match json {
    Object(fields) =>
      match fields.get(name) {
        Some(Object(value)) => value
        _ => Map([])
      }
    _ => Map([])
  }
}

///|
fn optional_string_array_field(json : Json, name : String) -> Array[String] {
  match json {
    Object(fields) =>
      match fields.get(name) {
        Some(Array(items)) => string_array(items).unwrap_or([])
        _ => []
      }
    _ => []
  }
}

///|
fn optional_bool_field(json : Json, name : String) -> Bool {
  match json {
    Object(fields) =>
      match fields.get(name) {
        Some(True) => true
        _ => false
      }
    _ => false
  }
}

///|
fn optional_number_field(json : Json, name : String) -> Int64? {
  match json {
    Object(fields) =>
      match fields.get(name) {
        Some(Number(value, ..)) =>
          if value >= 0.0 {
            Some(value.to_int64())
          } else {
            None
          }
        _ => None
      }
    _ => None
  }
}

///|
fn client_restore(json : Json) -> Client? {
  guard json
    is {
      "client_id": String(client_id),
      "redirect_uris": Array(redirect_items),
      "scopes": Array(scope_items),
      "auth_method": String(auth_method),
      "jwks": Array(jwk_items),
      "post_logout_redirect_uris": Array(logout_items),
      ..
    } else {
    return None
  }
  let redirect_uris = match string_array(redirect_items) {
    Some(values) => values
    None => return None
  }
  let scopes = match string_array(scope_items) {
    Some(values) => values
    None => return None
  }
  let post_logout_redirect_uris = match string_array(logout_items) {
    Some(values) => values
    None => return None
  }
  let response_types = match json {
    Object(fields) =>
      match fields.get("response_types") {
        Some(Array(items)) =>
          match string_array(items) {
            Some(values) => values
            None => return None
          }
        _ => []
      }
    _ => []
  }
  let jwks : Array[Jwk] = []
  for item in jwk_items {
    guard jwk_restore(item) is Some(jwk) else { return None }
    jwks.push(jwk)
  }
  let keys = match json {
    { "jose_keys": Array(keys), .. } => keys
    _ => []
  }
  guard json is Object(jose_fields) else { return None }
  let jose = match client_jose_from_fields(jose_fields, keys) {
    Ok(jose) => jose
    Err(_) => return None
  }
  Some({
    client_id,
    application_type: optional_string_field(json, "application_type").unwrap_or(
      "web",
    ),
    client_name: optional_string_field(json, "client_name"),
    grant_types: optional_string_array_field(json, "grant_types"),
    response_modes: optional_string_array_field(json, "response_modes"),
    default_max_age: optional_number_field(json, "default_max_age"),
    redirect_uris,
    scopes,
    response_types,
    subject_type: optional_string_field(json, "subject_type").unwrap_or(
      "public",
    ),
    sector_identifier_uri: optional_string_field(json, "sector_identifier_uri"),
    sector_identifier: optional_string_field(json, "sector_identifier"),
    auth_method,
    secret_hash: optional_string_field(json, "secret_hash"),
    jwt_secret: optional_string_field(json, "jwt_secret"),
    jwks,
    jose,
    ciba: match ciba_client_from_fields(jose_fields) {
      Ok(value) => value
      Err(_) => return None
    },
    tls_client_subject: optional_string_field(json, "tls_client_subject"),
    tls_subject_selector: match client_tls_selector(jose_fields) {
      Ok(value) => value
      Err(_) => return None
    },
    backchannel_logout_uri: optional_string_field(
      json, "backchannel_logout_uri",
    ),
    backchannel_logout_session_required: optional_bool_field(
      json, "backchannel_logout_session_required",
    ),
    client_notification_endpoint: optional_string_field(
      json, "client_notification_endpoint",
    ),
    post_logout_redirect_uris,
    id_token_encrypted_response_alg: optional_string_field(
      json, "id_token_encrypted_response_alg",
    ),
    introspection_signed_response_alg: optional_string_field(
      json, "introspection_signed_response_alg",
    ),
    id_token_encrypted_response_enc: optional_string_field(
      json, "id_token_encrypted_response_enc",
    ),
    userinfo_signed_response_alg: optional_string_field(
      json, "userinfo_signed_response_alg",
    ),
    userinfo_encrypted_response_alg: optional_string_field(
      json, "userinfo_encrypted_response_alg",
    ),
    userinfo_encrypted_response_enc: optional_string_field(
      json, "userinfo_encrypted_response_enc",
    ),
    introspection_encrypted_response_alg: optional_string_field(
      json, "introspection_encrypted_response_alg",
    ),
    introspection_encrypted_response_enc: optional_string_field(
      json, "introspection_encrypted_response_enc",
    ),
    authorization_signed_response_alg: optional_string_field(
      json, "authorization_signed_response_alg",
    ),
    authorization_encrypted_response_alg: optional_string_field(
      json, "authorization_encrypted_response_alg",
    ),
    authorization_encrypted_response_enc: optional_string_field(
      json, "authorization_encrypted_response_enc",
    ),
    request_object_signing_alg: optional_string_field(
      json, "request_object_signing_alg",
    ),
    require_signed_request_object: optional_bool_field(
      json, "require_signed_request_object",
    ),
    require_pushed_authorization_requests: optional_bool_field(
      json, "require_pushed_authorization_requests",
    ),
    request_object_encryption_alg: optional_string_field(
      json, "request_object_encryption_alg",
    ),
    request_object_encryption_enc: optional_string_field(
      json, "request_object_encryption_enc",
    ),
    dpop_bound_access_tokens: optional_bool_field(
      json, "dpop_bound_access_tokens",
    ),
    tls_client_certificate_bound_access_tokens: optional_bool_field(
      json, "tls_client_certificate_bound_access_tokens",
    ),
    default_acr_values: optional_string_array_field(json, "default_acr_values"),
    require_auth_time: optional_bool_field(json, "require_auth_time"),
    extra_metadata: optional_object_field(json, "extra_metadata"),
  })
}

///|
fn dynamic_client_record(record : DynamicClientRecord) -> Json {
  {
    "client": client_entry(record.client),
    "metadata": record.metadata,
    "token_hash": Json::string(record.token_hash),
    "policies": Json::array(record.policies.map(Json::string)),
  }
}

///|
fn dynamic_client_restore(json : Json) -> DynamicClientRecord? {
  guard json
    is {
      "client": Object(_),
      "metadata": Object(_),
      "token_hash": String(token_hash),
      ..
    } else {
    return None
  }
  let client = match json {
    { "client": client_json, .. } =>
      match client_restore(client_json) {
        Some(client) => client
        None => return None
      }
    _ => return None
  }
  let metadata = match json {
    { "metadata": metadata, .. } => metadata
    _ => return None
  }
  let policies = match json {
    { "policies": Array(items), .. } =>
      match string_array(items) {
        Some(names) => names
        None => return None
      }
    { "policies": _, .. } => return None
    _ => []
  }
  Some({ client, metadata, token_hash, policies, })
}

///|
fn Provider::dynamic_record(
  self : Provider,
  client_id : String,
) -> DynamicClientRecord? {
  match (self.dynamic_clients.get)(store_key("registration", client_id)) {
    Some(record) => dynamic_client_restore(record)
    None => None
  }
}

///|
fn valid_dynamic_client(
  client : Client,
  trust_proxy_client_cert : Bool,
  enabled~ : EnabledJwa = EnabledJwa::default(),
) -> Bool {
  !client.client_id.is_empty() &&
  !client.scopes.is_empty() &&
  client.scopes.all(valid_scope_token) &&
  client.redirect_uris.all(valid_redirect_uri) &&
  client.post_logout_redirect_uris.all(valid_redirect_uri) &&
  (match client.backchannel_logout_uri {
    Some(uri) => valid_redirect_uri(uri)
    None => true
  }) &&
  valid_ciba_client(client, ["poll", "ping"], enabled) &&
  valid_client_auth(client) &&
  valid_client_jose(client, enabled) &&
  valid_id_token_encryption(client, enabled~) &&
  valid_introspection_signing(client, enabled~) &&
  valid_userinfo_response(client, enabled~) &&
  (match client.request_object_signing_alg {
    Some(alg) => enabled.request_object_signing_alg_values().contains(alg)
    None => true
  }) &&
  (match client.request_object_encryption_alg {
    Some(alg) =>
      enabled.request_object_encryption_alg_values().contains(alg) &&
      (match client.request_object_encryption_enc {
        Some(enc) =>
          enabled.request_object_encryption_enc_values().contains(enc)
        None => true
      })
    None => client.request_object_encryption_enc is None
  }) &&
  !(client.dpop_bound_access_tokens &&
  client.tls_client_certificate_bound_access_tokens) &&
  !((
    client.dpop_bound_access_tokens ||
    client.tls_client_certificate_bound_access_tokens
  ) &&
  client.response_types.any(rt => response_type_requests(rt, "token"))) &&
  (match client.authorization_signed_response_alg {
    Some(alg) => enabled.authorization_signing_alg_values().contains(alg)
    None => true
  }) &&
  valid_encrypted_response(
    client.authorization_encrypted_response_alg,
    client.authorization_encrypted_response_enc,
    client.jwks,
    client=Some(client),
  ) &&
  (client.auth_method != client_auth_tls || trust_proxy_client_cert)
}

///|
pub fn Provider::register_dynamic_client(
  self : Provider,
  registration : ClientRegistration,
  token_hash : String,
  policies~ : Array[String] = [],
) -> Result[Unit, ConfigError] {
  let client = registration.client
  guard !self.clients.contains(client.client_id) &&
    !self.dynamic_clients.has(store_key("client", client.client_id)) else {
    return Err(DuplicateClient(client.client_id))
  }
  guard valid_ciba_client(client, self.ciba_delivery_modes, self.enabled_jwa) else {
    return Err(InvalidClient(client.client_id))
  }
  guard (
      !client.require_signed_request_object || self.features().request_objects()
    ) &&
    (
      !client.require_pushed_authorization_requests ||
      self.features().pushed_authorization_requests()
    ) &&
    (!client.dpop_bound_access_tokens || self.features().dpop()) &&
    (
      !client.tls_client_certificate_bound_access_tokens ||
      self.cert_bound_tokens()
    ) else {
    return Err(InvalidClient(client.client_id))
  }
  guard client.response_types.all(item => self.response_types.contains(item)) else {
    return Err(InvalidClient(client.client_id))
  }
  guard self.subject_types.contains(client.subject_type) &&
    (client.subject_type != "pairwise" || self.pairwise_identifier is Some(_)) else {
    return Err(InvalidClient(client.client_id))
  }
  guard self.client_auth_methods().contains(client.auth_method) else {
    return Err(InvalidClient(client.client_id))
  }
  guard valid_dynamic_client(
    client,
    self.trust_proxy_client_cert || self.mtls is Some(_),
    enabled=self.enabled_jwa,
  ) else {
    return Err(InvalidClient(client.client_id))
  }
  // The deployment's own rules run last, on the metadata as the client sent it, so a
  // refusal reads as a policy decision rather than a malformed request.
  match
    evaluate_registration(self.registration_rules, {
      client_id: client.client_id,
      metadata: registration.metadata,
      updating: false,
    }) {
    Ok(_) => ()
    Err(reason) => return Err(InvalidConfig(reason))
  }
  (self.dynamic_clients.put)(
    store_key("client", client.client_id),
    client_entry(client),
  )
  (self.dynamic_clients.put)(
    store_key("registration", client.client_id),
    dynamic_client_record({
      client,
      metadata: registration.metadata,
      token_hash,
      policies: policies.copy(),
    }),
  )
  Ok(())
}

///|
pub fn Provider::update_dynamic_client(
  self : Provider,
  client_id : String,
  registration : ClientRegistration,
) -> Result[Unit, ConfigError] {
  let existing = match self.dynamic_record(client_id) {
    Some(record) => record
    None => return Err(InvalidClient(client_id))
  }
  guard valid_ciba_client(
      registration.client,
      self.ciba_delivery_modes,
      self.enabled_jwa,
    ) &&
    registration.client.client_id == client_id &&
    self.client_auth_methods().contains(registration.client.auth_method) &&
    valid_dynamic_client(
      registration.client,
      self.trust_proxy_client_cert || self.mtls is Some(_),
      enabled=self.enabled_jwa,
    ) &&
    (
      !registration.client.require_signed_request_object ||
      self.features().request_objects()
    ) &&
    (
      !registration.client.require_pushed_authorization_requests ||
      self.features().pushed_authorization_requests()
    ) &&
    (!registration.client.dpop_bound_access_tokens || self.features().dpop()) &&
    (
      !registration.client.tls_client_certificate_bound_access_tokens ||
      self.cert_bound_tokens()
    ) &&
    self.subject_types.contains(registration.client.subject_type) &&
    (
      registration.client.subject_type != "pairwise" ||
      self.pairwise_identifier is Some(_)
    ) else {
    return Err(InvalidClient(client_id))
  }
  match
    evaluate_registration(self.registration_rules, {
      client_id,
      metadata: registration.metadata,
      updating: true,
    }) {
    Ok(_) => ()
    Err(reason) => return Err(InvalidConfig(reason))
  }
  (self.dynamic_clients.put)(
    store_key("client", client_id),
    client_entry(registration.client),
  )
  (self.dynamic_clients.put)(
    store_key("registration", client_id),
    dynamic_client_record({
      client: registration.client,
      metadata: registration.metadata,
      token_hash: existing.token_hash,
      policies: existing.policies.copy(),
    }),
  )
  Ok(())
}

///|
pub fn Provider::delete_dynamic_client(
  self : Provider,
  client_id : String,
) -> Bool {
  guard self.dynamic_record(client_id) is Some(_) else { return false }
  (self.dynamic_clients.delete)(store_key("client", client_id))
  (self.dynamic_clients.delete)(store_key("registration", client_id))
  true
}

///|
pub fn Provider::registration_metadata(
  self : Provider,
  client_id : String,
) -> Json? {
  match self.dynamic_record(client_id) {
    Some(record) => Some(record.metadata)
    None => None
  }
}

///|
pub fn Provider::registration_client_policies(
  self : Provider,
  client_id : String,
) -> Array[String] {
  match self.dynamic_record(client_id) {
    Some(record) => record.policies.copy()
    None => []
  }
}

///|
pub fn Provider::verify_registration_token(
  self : Provider,
  client_id : String,
  token : String,
) -> Bool {
  match self.dynamic_record(client_id) {
    Some(record) => verify_password(token, record.token_hash)
    None => false
  }
}

///|
/// Replace a dynamic client's registration access token hash (upstream
/// `RegistrationAccessToken` rotation on update). Returns whether the client
/// has a registration record.
pub fn Provider::rotate_registration_access_token(
  self : Provider,
  client_id : String,
  token_hash : String,
) -> Bool {
  match self.dynamic_record(client_id) {
    Some(record) => {
      let updated = { ..record, token_hash, }
      (self.dynamic_clients.put)(
        store_key("registration", client_id),
        dynamic_client_record(updated),
      )
      true
    }
    None => false
  }
}

///|
fn registration_optional_string(
  fields : Map[String, Json],
  name : String,
) -> Result[String?, String] {
  match fields.get(name) {
    Some(String(value)) => Ok(Some(value))
    Some(Null) => Ok(None)
    Some(_) => Err(name + " must be a string")
    None => Ok(None)
  }
}

///|
fn registration_optional_array(
  fields : Map[String, Json],
  name : String,
) -> Result[Array[String], String] {
  match fields.get(name) {
    Some(Array(items)) =>
      match string_array(items) {
        Some(values) => Ok(values)
        None => Err(name + " must contain only strings")
      }
    Some(_) => Err(name + " must be an array of strings")
    None => Ok([])
  }
}

///|
fn registration_optional_bool(
  fields : Map[String, Json],
  name : String,
) -> Result[Bool, String] {
  match fields.get(name) {
    Some(True) => Ok(true)
    Some(False) => Ok(false)
    Some(_) => Err(name + " must be a boolean")
    None => Ok(false)
  }
}

///|
fn registration_optional_non_negative_integer(
  fields : Map[String, Json],
  name : String,
) -> Result[Int64?, String] {
  match fields.get(name) {
    Some(Number(value, ..)) =>
      if value >= 0.0 {
        Ok(Some(value.to_int64()))
      } else {
        Err(name + " must not be negative")
      }
    Some(Null) => Ok(None)
    Some(_) => Err(name + " must be a number")
    None => Ok(None)
  }
}

///|
/// RFC 7591 §2: a registration document may name helper documents by URL instead
/// of inlining them. The engine never reaches the network itself, so the host
/// reads these first and hands the bytes back in `documents`.
pub fn registration_fetch_targets(json : Json) -> Array[String] {
  let targets : Array[String] = []
  match json {
    Object(fields) =>
      for name in ["jwks_uri", "sector_identifier_uri"] {
        if fields.get(name) is Some(String(uri)) &&
          valid_fetch_url(uri) &&
          !targets.contains(uri) {
          targets.push(uri)
        }
      }
    _ => ()
  }
  targets
}

///|
/// A helper document URL must be https and carry no fragment. Reaching plain http
/// from a server that is itself supposed to be TLS-protected would let an attacker
/// on the path choose a client's keys.
fn valid_fetch_url(uri : String) -> Bool {
  uri.has_prefix("https://") && uri.length() > 8 && !uri.contains("#")
}

///|
/// Resolve the client's public keys: inline `jwks` wins, otherwise `jwks_uri` is
/// read from the documents the host fetched. A `jwks_uri` without a document is a
/// registration error rather than a client whose keys are silently missing.
fn registration_jwks(
  fields : Map[String, Json],
  documents : Map[String, String],
) -> Result[Array[Json], String] {
  let inline = fields.get("jwks")
  let uri = match registration_optional_string(fields, "jwks_uri") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  guard !(inline is Some(_) && uri is Some(_)) else {
    return Err("jwks and jwks_uri cannot both be registered")
  }
  let raw = match uri {
    None => inline
    Some(uri) => {
      guard valid_fetch_url(uri) else {
        return Err("jwks_uri must be an https URL without a fragment")
      }
      let document = match documents.get(uri) {
        Some(document) => document
        None => return Err("jwks_uri could not be read")
      }
      Some(
        @json.parse(document) catch {
          _ => return Err("jwks_uri did not return JSON")
        },
      )
    }
  }
  let items = match raw {
    None => []
    Some(Array(items)) => items
    Some({ "keys": Array(items), .. }) => items
    _ => return Err("jwks must contain a keys array")
  }
  if uri is Some(_) && items.is_empty() {
    return Err("jwks_uri returned no keys")
  }
  let keys : Array[Json] = []
  for item in items {
    match normalized_public_jwk(item) {
      Ok(key) => keys.push(key)
      Err(error) => return Err(error)
    }
  }
  Ok(keys)
}

///|
/// RFC 7591 §2: with a `sector_identifier_uri`, every redirect_uri of the client
/// must appear in the array that URL returns. That is what lets clients that share
/// a sector identifier be recognised as one party.
fn check_sector_identifier(
  fields : Map[String, Json],
  redirect_uris : Array[String],
  response_types : Array[String],
  grant_types : Array[String],
  jwks_uri : String?,
  documents : Map[String, String],
) -> Result[String?, String] {
  let sector = match
    registration_optional_string(fields, "sector_identifier_uri") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match sector {
    None => Ok(None)
    Some(uri) => {
      guard valid_fetch_url(uri) &&
        (match uri_host(uri) {
          Some(_) => true
          None => false
        }) else {
        return Err(
          "sector_identifier_uri must be an https URL without a fragment",
        )
      }
      let document = match documents.get(uri) {
        Some(document) => document
        None => return Err("sector_identifier_uri could not be read")
      }
      let parsed = @json.parse(document) catch {
        _ => return Err("sector_identifier_uri did not return JSON")
      }
      let allowed = match parsed {
        Array(items) =>
          match string_array(items) {
            Some(values) => values
            None => return Err("sector_identifier_uri must list redirect URIs")
          }
        _ => return Err("sector_identifier_uri must return a JSON array")
      }
      // Upstream sector_validate.js only checks the redirect list when the
      // client has response types.
      if !response_types.is_empty() {
        guard redirect_uris.all(uri => allowed.contains(uri)) else {
          return Err("a redirect_uri is not listed by sector_identifier_uri")
        }
      }
      if grant_types.contains(grant_type_ciba) ||
        grant_types.contains(grant_type_device_code) {
        match jwks_uri {
          Some(uri) =>
            if !allowed.contains(uri) {
              return Err(
                "client's jwks_uri must be included in the sector_identifier_uri response",
              )
            }
          None => ()
        }
      }
      Ok(Some(uri))
    }
  }
}

///|

///|
/// Parse and validate RFC 7591 client metadata. `secret_hash` is supplied by the
/// host for basic/post clients; the parser never sees the plaintext secret.
/// `documents` carries the bytes of any helper URL the registration named, which
/// the host fetched beforehand.
pub fn parse_client_registration(
  json : Json,
  client_id : String,
  secret_hash : String?,
  jwt_secret : String?,
  documents~ : Map[String, String] = Map([]),
  supported_response_types~ : Array[String] = [
    "code", "code id_token", "code token", "code id_token token", "id_token", "id_token token",
    "none",
  ],
  extra_client_metadata~ : ExtraClientMetadata = ExtraClientMetadata::default(),
  source~ : ClientMetadataSource = ClientMetadataSource::Registration,
  subject_types~ : Array[String] = ["public"],
  enabled_jwa~ : EnabledJwa = EnabledJwa::default(),
  default_auth_method~ : String = client_auth_basic,
  default_response_types~ : Array[String] = ["code"],
  default_grant_types~ : Array[String] = ["authorization_code"],
  features~ : Features = Features::default(),
  mtls_enabled~ : Bool = false,
  certificate_bound_access_tokens~ : Bool = false,
  client_defaults~ : ClientDefaults = ClientDefaults::default(),
) -> Result[ClientRegistration, String] {
  let raw_fields = match json {
    Object(fields) => fields
    _ => return Err("registration body must be a JSON object")
  }
  // Upstream extraClientMetadata: recognised metadata and the deployment's listed
  // properties are kept, the validator runs once per listed property, and the
  // metadata it leaves behind is what the parser and the response read.
  let (fields, extra_metadata) = match
    resolve_extra_client_metadata(
      extra_client_metadata,
      source,
      raw_fields,
      features~,
      mtls_enabled~,
      certificate_bound_access_tokens~,
    ) {
    Ok(resolved) => resolved
    Err(reason) => return Err(reason)
  }
  let redirect_uris = match
    registration_optional_array(fields, "redirect_uris") {
    Ok(values) => values
    Err(error) => return Err(error)
  }
  let grant_types = match fields.get("grant_types") {
    Some(Array(items)) =>
      match string_array(items) {
        Some(values) => values
        None => return Err("grant_types must contain only strings")
      }
    Some(_) => return Err("grant_types must be an array")
    None => default_grant_types.copy()
  }
  let application_type = match
    registration_optional_string(fields, "application_type") {
    Ok(Some(value)) => value
    Ok(None) => "web"
    Err(error) => return Err(error)
  }
  guard application_type == "web" || application_type == "native" else {
    return Err("unsupported application_type")
  }
  let response_modes = match
    registration_optional_array(fields, "response_modes") {
    Ok(values) => values
    Err(error) => return Err(error)
  }
  guard response_modes.all(item => !item.is_empty()) else {
    return Err("response_modes must not be empty strings")
  }
  let default_max_age = match
    registration_optional_non_negative_integer(fields, "default_max_age") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let auth_method = match
    registration_optional_string(fields, "token_endpoint_auth_method") {
    Ok(Some(value)) => value
    Ok(None) => default_auth_method
    Err(error) => return Err(error)
  }
  let subject_type = match
    registration_optional_string(fields, "subject_type") {
    Ok(Some(value)) => value
    Ok(None) =>
      if subject_types.length() == 1 && subject_types[0] == "pairwise" {
        "pairwise"
      } else {
        "public"
      }
    Err(error) => return Err(error)
  }
  guard subject_types.contains(subject_type) else {
    return Err("unsupported subject_type")
  }
  let jwks_uri = match registration_optional_string(fields, "jwks_uri") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let scopes_text = match registration_optional_string(fields, "scope") {
    Ok(Some(value)) => value
    Ok(None) => "openid"
    Err(error) => return Err(error)
  }
  let scopes = scopes_text.split(" ").map(part => part.to_owned()).collect()
  let post_logout_redirect_uris = match
    registration_optional_array(fields, "post_logout_redirect_uris") {
    Ok(values) => values
    Err(error) => return Err(error)
  }
  let backchannel_logout_uri = match
    registration_optional_string(fields, "backchannel_logout_uri") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let backchannel_logout_session_required = match
    fields.get("backchannel_logout_session_required") {
    Some(True) => true
    _ => false
  }
  let public_keys = match registration_jwks(fields, documents) {
    Ok(keys) => keys
    Err(error) => return Err(error)
  }
  let jwks = public_keys.filter_map(jwk_restore)
  let jose = match client_jose_from_fields(fields, public_keys) {
    Ok(jose) => jose
    Err(error) => return Err(error)
  }
  let tls_client_subject = match
    registration_optional_string(fields, "tls_client_auth_subject") {
    Ok(Some(value)) => Some(value)
    Ok(None) =>
      match registration_optional_string(fields, "tls_client_auth_subject_dn") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
    Err(error) => return Err(error)
  }
  let client_name = match registration_optional_string(fields, "client_name") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // OIDC Core 5.2: a client may ask for an encrypted ID Token, which needs its
  // public key in `jwks`.
  let id_token_encrypted_response_alg = match
    registration_optional_string(fields, "id_token_encrypted_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let id_token_encrypted_response_enc = match
    registration_optional_string(fields, "id_token_encrypted_response_enc") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let client_notification_endpoint = match
    registration_optional_string(
      fields,
      if fields.contains("backchannel_client_notification_endpoint") {
        "backchannel_client_notification_endpoint"
      } else {
        "client_notification_endpoint"
      },
    ) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // RFC 7662 §2.1: a client may require its introspection answers signed. Naming
  // an algorithm this deployment does not sign with is refused here, so the
  // response shape never depends on an algorithm we would have to ignore.
  let introspection_signed_response_alg = match
    registration_optional_string(fields, "introspection_signed_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let signed_alg_ok = match introspection_signed_response_alg {
    Some(alg) => enabled_jwa.introspection_signing_alg_values().contains(alg)
    None => true
  }
  guard signed_alg_ok else {
    return Err("unsupported introspection_signed_response_alg")
  }
  let userinfo_signed_response_alg = match
    registration_optional_string(fields, "userinfo_signed_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo_encrypted_response_alg = match
    registration_optional_string(fields, "userinfo_encrypted_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo_encrypted_response_enc = match
    registration_optional_string(fields, "userinfo_encrypted_response_enc") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection_encrypted_response_alg = match
    registration_optional_string(fields, "introspection_encrypted_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection_encrypted_response_enc = match
    registration_optional_string(fields, "introspection_encrypted_response_enc") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let request_object_signing_alg = match
    registration_optional_string(fields, "request_object_signing_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let request_object_alg_ok = match request_object_signing_alg {
    Some(alg) => enabled_jwa.request_object_signing_alg_values().contains(alg)
    None => true
  }
  guard request_object_alg_ok else {
    return Err("unsupported request_object_signing_alg")
  }
  let authorization_signed_response_alg = match
    registration_optional_string(fields, "authorization_signed_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let authorization_alg_ok = match authorization_signed_response_alg {
    Some(alg) => enabled_jwa.authorization_signing_alg_values().contains(alg)
    None => true
  }
  guard authorization_alg_ok else {
    return Err("unsupported authorization_signed_response_alg")
  }
  let authorization_encrypted_response_alg = match
    registration_optional_string(fields, "authorization_encrypted_response_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let authorization_encrypted_response_enc = match
    registration_optional_string(fields, "authorization_encrypted_response_enc") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let default_acr_values = match
    registration_optional_array(fields, "default_acr_values") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let require_auth_time = match
    registration_optional_bool(fields, "require_auth_time") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo_signed_ok = match userinfo_signed_response_alg {
    Some(alg) => enabled_jwa.userinfo_signing_alg_values().contains(alg)
    None => true
  }
  guard userinfo_signed_ok else {
    return Err("unsupported userinfo_signed_response_alg")
  }
  let declared_response_types = match fields.get("response_types") {
    Some(Array(items)) =>
      match string_array(items) {
        Some(values) => values
        None => return Err("response_types must contain only strings")
      }
    Some(_) => return Err("response_types must be an array")
    None => default_response_types.copy()
  }
  // RFC 7591 §2 + upstream client_schema.js: response_types are stored in
  // canonical form and must be response types this deployment supports.
  let response_types = match canonical_response_types(declared_response_types) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  guard response_types.all(item => supported_response_types.contains(item)) else {
    return Err("response_types are inconsistent with grant_types")
  }
  // Upstream client_schema.js: grant_types follows the response types.
  let grant_types = reconcile_grant_types(response_types, grant_types)
  let has_code_grant = grant_types.contains("authorization_code")
  let supported_grants = [
    "authorization_code", "refresh_token", "client_credentials", grant_type_device_code,
    "implicit",
  ]
  guard grant_types.all(item => supported_grants.contains(item)) else {
    return Err("unsupported grant_types")
  }
  guard !grant_types.contains("refresh_token") ||
    grant_types.contains("authorization_code") ||
    grant_types.contains(grant_type_device_code) else {
    return Err("refresh_token requires authorization_code or device_code")
  }
  guard response_types.is_empty() || !redirect_uris.is_empty() else {
    return Err("redirect_uris must contain members")
  }
  // RFC 7591 §2 + upstream client_schema.js/sector_validate.js: validate the
  // sector identifier document, then the pairwise-client requirements (sector
  // derivation, multi-host redirects, and backend grants).
  let sector_identifier_uri = match
    check_sector_identifier(
      fields, redirect_uris, response_types, grant_types, jwks_uri, documents,
    ) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let pairwise = subject_type == "pairwise"
  if pairwise {
    if grant_types.contains(grant_type_device_code) ||
      grant_types.contains(grant_type_ciba) {
      for grant in [grant_type_device_code, grant_type_ciba] {
        if grant_types.contains(grant) {
          guard auth_method == client_auth_private_key_jwt ||
            auth_method == "self_signed_tls_client_auth" else {
            return Err(
              "pairwise " +
              grant +
              " clients must utilize private_key_jwt or self_signed_tls_client_auth token endpoint authentication methods",
            )
          }
        }
      }
      guard jwks_uri is Some(_) else {
        return Err("jwks_uri is mandatory property")
      }
      if !response_types.is_empty() {
        guard sector_identifier_uri is Some(_) else {
          return Err("sector_identifier_uri is mandatory property")
        }
      }
    }
    if !response_types.is_empty() &&
      distinct_redirect_hosts(redirect_uris) > 1 &&
      sector_identifier_uri is None {
      return Err("sector_identifier_uri is mandatory property")
    }
  }
  let sector_identifier = match
    determine_sector_identifier(
      subject_type, sector_identifier_uri, redirect_uris, response_types, grant_types,
      jwks_uri,
    ) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  guard !scopes.is_empty() &&
    scopes.all(valid_scope_token) &&
    redirect_uris.all(valid_redirect_uri) &&
    post_logout_redirect_uris.all(valid_redirect_uri) else {
    return Err("invalid redirect_uris, scopes or post_logout_redirect_uris")
  }
  guard scopes.contains("openid") || !has_code_grant else {
    return Err("authorization_code clients require the openid scope")
  }
  guard auth_method != client_auth_none ||
    !grant_types.contains("client_credentials") else {
    return Err("client_credentials requires a confidential client")
  }
  guard auth_method == client_auth_none ||
    auth_method == client_auth_basic ||
    auth_method == client_auth_post ||
    auth_method == client_auth_secret_jwt ||
    auth_method == client_auth_private_key_jwt ||
    auth_method == "self_signed_tls_client_auth" ||
    auth_method == client_auth_tls ||
    auth_method == client_auth_attest_jwt ||
    auth_method == client_auth_attest_jwt_dpop else {
    return Err("unsupported token_endpoint_auth_method")
  }
  guard client_notification_endpoint is None ||
    (match client_notification_endpoint {
      Some(uri) => valid_redirect_uri(uri)
      None => true
    }) else {
    return Err("invalid client_notification_endpoint")
  }
  // Upstream client_schema.js: feature-gated metadata is only present when its
  // feature is enabled (resolve_extra_client_metadata already stripped it
  // otherwise), the omitted value comes from clientDefaults, and the feature
  // policy can require these for every client.
  let require_signed_request_object = if features.request_objects() {
    let declared = match fields.get("require_signed_request_object") {
      None => client_defaults.require_signed_request_object
      Some(True) => true
      Some(False) => false
      Some(_) => return Err("require_signed_request_object must be a boolean")
    }
    declared || features.require_signed_request_object()
  } else {
    false
  }
  let require_pushed_authorization_requests = if features.pushed_authorization_requests() {
    let declared = match fields.get("require_pushed_authorization_requests") {
      None => client_defaults.require_pushed_authorization_requests
      Some(True) => true
      Some(False) => false
      Some(_) =>
        return Err("require_pushed_authorization_requests must be a boolean")
    }
    declared || features.require_pushed_authorization_requests()
  } else {
    false
  }
  let dpop_bound_access_tokens = if features.dpop() {
    match fields.get("dpop_bound_access_tokens") {
      None => client_defaults.dpop_bound_access_tokens
      Some(True) => true
      Some(False) => false
      Some(_) => return Err("dpop_bound_access_tokens must be a boolean")
    }
  } else {
    false
  }
  let tls_client_certificate_bound_access_tokens = if mtls_enabled &&
    certificate_bound_access_tokens {
    match fields.get("tls_client_certificate_bound_access_tokens") {
      None => client_defaults.tls_client_certificate_bound_access_tokens
      Some(True) => true
      Some(False) => false
      Some(_) =>
        return Err(
          "tls_client_certificate_bound_access_tokens must be a boolean",
        )
    }
  } else {
    false
  }
  guard !(dpop_bound_access_tokens && tls_client_certificate_bound_access_tokens) else {
    return Err(
      "only one proof of possession mechanism can be made required at a time",
    )
  }
  if (dpop_bound_access_tokens || tls_client_certificate_bound_access_tokens) &&
    response_types.any(rt => response_type_requests(rt, "token")) {
    return Err(
      "response_types must not include \"token\" when a proof of possession mechanism is used",
    )
  }
  let request_object_encryption_enabled = features.request_objects() &&
    features.encryption()
  let request_object_encryption_alg = if request_object_encryption_enabled {
    match fields.get("request_object_encryption_alg") {
      None => client_defaults.request_object_encryption_alg
      Some(String(value)) => Some(value)
      Some(Null) => None
      Some(_) => return Err("request_object_encryption_alg must be a string")
    }
  } else {
    None
  }
  let request_object_encryption_enc_declared = if request_object_encryption_enabled {
    match fields.get("request_object_encryption_enc") {
      None => client_defaults.request_object_encryption_enc
      Some(String(value)) => Some(value)
      Some(Null) => None
      Some(_) => return Err("request_object_encryption_enc must be a string")
    }
  } else {
    None
  }
  let request_object_encryption_enc = match request_object_encryption_alg {
    None =>
      if request_object_encryption_enc_declared is Some(_) {
        return Err(
          "request_object_encryption_alg is mandatory property when request_object_encryption_enc is provided",
        )
      } else {
        None
      }
    Some(alg) => {
      guard enabled_jwa.request_object_encryption_alg_values().contains(alg) else {
        return Err("unsupported request_object_encryption_alg")
      }
      let enc = match request_object_encryption_enc_declared {
        Some(enc) => enc
        None => "A128CBC-HS256"
      }
      guard enabled_jwa.request_object_encryption_enc_values().contains(enc) else {
        return Err("unsupported request_object_encryption_enc")
      }
      Some(enc)
    }
  }
  let client = {
    client_id,
    application_type,
    client_name,
    grant_types: grant_types.copy(),
    response_modes: response_modes.copy(),
    default_max_age,
    redirect_uris: redirect_uris.copy(),
    scopes: scopes.copy(),
    response_types: response_types.copy(),
    subject_type,
    sector_identifier_uri,
    sector_identifier,
    auth_method,
    secret_hash,
    jwt_secret,
    jwks: jwks.copy(),
    jose,
    ciba: match ciba_client_from_fields(fields) {
      Ok(value) => value
      Err(reason) => return Err(reason)
    },
    tls_client_subject,
    tls_subject_selector: match client_tls_selector(fields) {
      Ok(value) => value
      Err(reason) => return Err(reason)
    },
    backchannel_logout_uri,
    client_notification_endpoint,
    post_logout_redirect_uris: post_logout_redirect_uris.copy(),
    id_token_encrypted_response_alg,
    introspection_signed_response_alg,
    id_token_encrypted_response_enc,
    userinfo_signed_response_alg,
    userinfo_encrypted_response_alg,
    userinfo_encrypted_response_enc,
    introspection_encrypted_response_alg,
    introspection_encrypted_response_enc,
    authorization_signed_response_alg,
    authorization_encrypted_response_alg,
    authorization_encrypted_response_enc,
    request_object_signing_alg,
    require_signed_request_object,
    require_pushed_authorization_requests,
    request_object_encryption_alg,
    request_object_encryption_enc,
    dpop_bound_access_tokens,
    tls_client_certificate_bound_access_tokens,
    default_acr_values: default_acr_values.copy(),
    require_auth_time,
    backchannel_logout_session_required,
    extra_metadata,
  }
  guard valid_id_token_encryption(client, enabled=enabled_jwa) else {
    return Err("unsupported id_token encrypted response configuration")
  }
  guard valid_introspection_signing(client, enabled=enabled_jwa) else {
    return Err("unsupported introspection encrypted response configuration")
  }
  guard valid_userinfo_response(client, enabled=enabled_jwa) else {
    return Err("unsupported userinfo response configuration")
  }
  guard valid_encrypted_response(
    client.authorization_encrypted_response_alg,
    client.authorization_encrypted_response_enc,
    client.jwks,
    client=Some(client),
  ) else {
    return Err("unsupported authorization encrypted response configuration")
  }
  guard valid_dynamic_client(client, true, enabled=enabled_jwa) else {
    return Err("client metadata does not match the authentication method")
  }
  let metadata : Map[String, Json] = {
    "client_id": Json::string(client_id),
    "application_type": Json::string(application_type),
    "redirect_uris": Json::array(redirect_uris.map(Json::string)),
    "grant_types": Json::array(grant_types.map(Json::string)),
    "response_types": Json::array(response_types.map(Json::string)),
    "token_endpoint_auth_method": Json::string(auth_method),
    "scope": Json::string(scopes.join(" ")),
    "subject_type": Json::string(subject_type),
  }
  if require_signed_request_object {
    metadata["require_signed_request_object"] = Json::boolean(true)
  }
  if require_pushed_authorization_requests {
    metadata["require_pushed_authorization_requests"] = Json::boolean(true)
  }
  if dpop_bound_access_tokens {
    metadata["dpop_bound_access_tokens"] = Json::boolean(true)
  }
  if tls_client_certificate_bound_access_tokens {
    metadata["tls_client_certificate_bound_access_tokens"] = Json::boolean(true)
  }
  if request_object_encryption_alg is Some(alg) {
    metadata["request_object_encryption_alg"] = Json::string(alg)
  }
  if request_object_encryption_enc is Some(enc) {
    metadata["request_object_encryption_enc"] = Json::string(enc)
  }
  if !response_modes.is_empty() {
    metadata["response_modes"] = Json::array(response_modes.map(Json::string))
  }
  if default_max_age is Some(max_age) {
    metadata["default_max_age"] = Json::number(max_age.to_double())
  }
  if sector_identifier_uri is Some(uri) {
    metadata["sector_identifier_uri"] = Json::string(uri)
  }
  metadata["id_token_signed_response_alg"] = Json::string(
    client.jose.id_token_alg(),
  )
  if client.jose.auth_alg() is Some(alg) {
    metadata["token_endpoint_auth_signing_alg"] = Json::string(alg)
  }
  if !public_keys.is_empty() {
    metadata["jwks"] = { "keys": Json::array(public_keys) }
  }
  if client.ciba.delivery_mode is Some(mode) {
    metadata["backchannel_token_delivery_mode"] = Json::string(mode)
    metadata["backchannel_user_code_parameter"] = Json::boolean(
      client.ciba.user_code_parameter,
    )
  }
  if client.ciba.request_signing_alg is Some(alg) {
    metadata["backchannel_authentication_request_signing_alg"] = Json::string(
      alg,
    )
  }
  if client.tls_subject_selector is Some((property, value)) {
    metadata[property] = Json::string(value)
  }
  if tls_client_subject is Some(subject) {
    metadata["tls_client_auth_subject"] = Json::string(subject)
  }
  if backchannel_logout_uri is Some(uri) {
    metadata["backchannel_logout_uri"] = Json::string(uri)
  }
  if client_notification_endpoint is Some(uri) {
    metadata["backchannel_client_notification_endpoint"] = Json::string(uri)
  }
  if !post_logout_redirect_uris.is_empty() {
    metadata["post_logout_redirect_uris"] = Json::array(
      post_logout_redirect_uris.map(Json::string),
    )
  }
  if client_name is Some(name) {
    metadata["client_name"] = Json::string(name)
  }
  if id_token_encrypted_response_alg is Some(alg) {
    metadata["id_token_encrypted_response_alg"] = Json::string(alg)
  }
  if introspection_signed_response_alg is Some(alg) {
    metadata["introspection_signed_response_alg"] = Json::string(alg)
  }
  if id_token_encrypted_response_enc is Some(enc) {
    metadata["id_token_encrypted_response_enc"] = Json::string(enc)
  }
  if userinfo_signed_response_alg is Some(alg) {
    metadata["userinfo_signed_response_alg"] = Json::string(alg)
  }
  if userinfo_encrypted_response_alg is Some(alg) {
    metadata["userinfo_encrypted_response_alg"] = Json::string(alg)
  }
  if userinfo_encrypted_response_enc is Some(enc) {
    metadata["userinfo_encrypted_response_enc"] = Json::string(enc)
  }
  if introspection_encrypted_response_alg is Some(alg) {
    metadata["introspection_encrypted_response_alg"] = Json::string(alg)
  }
  if introspection_encrypted_response_enc is Some(enc) {
    metadata["introspection_encrypted_response_enc"] = Json::string(enc)
  }
  if authorization_signed_response_alg is Some(alg) {
    metadata["authorization_signed_response_alg"] = Json::string(alg)
  }
  if authorization_encrypted_response_alg is Some(alg) {
    metadata["authorization_encrypted_response_alg"] = Json::string(alg)
  }
  if authorization_encrypted_response_enc is Some(enc) {
    metadata["authorization_encrypted_response_enc"] = Json::string(enc)
  }
  if request_object_signing_alg is Some(alg) {
    metadata["request_object_signing_alg"] = Json::string(alg)
  }
  if !default_acr_values.is_empty() {
    metadata["default_acr_values"] = Json::array(
      default_acr_values.map(Json::string),
    )
  }
  if require_auth_time {
    metadata["require_auth_time"] = Json::boolean(true)
  }
  // The listed extraClientMetadata properties are echoed back to the client as
  // they ended up after the deployment's validator ran.
  for key, value in extra_metadata {
    if !metadata.contains(key) {
      metadata[key] = value
    }
  }
  Ok({ client, metadata: Json::object(metadata), })
}
