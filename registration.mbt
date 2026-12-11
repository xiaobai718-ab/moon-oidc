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
    "redirect_uris": Json::array(client.redirect_uris.map(Json::string)),
    "scopes": Json::array(client.scopes.map(Json::string)),
    "auth_method": Json::string(client.auth_method),
    "jwks": Json::array(client.jwks.map(jwk_entry)),
    "post_logout_redirect_uris": Json::array(
      client.post_logout_redirect_uris.map(Json::string),
    ),
  }
  if client.secret_hash is Some(secret_hash) {
    fields["secret_hash"] = Json::string(secret_hash)
  }
  if client.jwt_secret is Some(jwt_secret) {
    fields["jwt_secret"] = Json::string(jwt_secret)
  }
  if client.tls_client_subject is Some(subject) {
    fields["tls_client_subject"] = Json::string(subject)
  }
  if client.backchannel_logout_uri is Some(uri) {
    fields["backchannel_logout_uri"] = Json::string(uri)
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
  let jwks : Array[Jwk] = []
  for item in jwk_items {
    guard jwk_restore(item) is Some(jwk) else { return None }
    jwks.push(jwk)
  }
  Some({
    client_id,
    redirect_uris,
    scopes,
    auth_method,
    secret_hash: optional_string_field(json, "secret_hash"),
    jwt_secret: optional_string_field(json, "jwt_secret"),
    jwks,
    tls_client_subject: optional_string_field(json, "tls_client_subject"),
    backchannel_logout_uri: optional_string_field(
      json, "backchannel_logout_uri",
    ),
    post_logout_redirect_uris,
    id_token_encrypted_response_alg: optional_string_field(
      json, "id_token_encrypted_response_alg",
    ),
    id_token_encrypted_response_enc: optional_string_field(
      json, "id_token_encrypted_response_enc",
    ),
  })
}

///|
fn dynamic_client_record(record : DynamicClientRecord) -> Json {
  {
    "client": client_entry(record.client),
    "metadata": record.metadata,
    "token_hash": Json::string(record.token_hash),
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
  Some({ client, metadata, token_hash, })
}

///|
fn Provider::all_clients(self : Provider) -> Array[Client] {
  let clients : Array[Client] = []
  for _, client in self.clients {
    clients.push(client)
  }
  for key in (self.dynamic_clients.list)("client") {
    match (self.dynamic_clients.get)(key) {
      Some(record) =>
        match client_restore(record) {
          Some(client) => clients.push(client)
          None => ()
        }
      None => ()
    }
  }
  clients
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
  valid_client_auth(client) &&
  (client.auth_method != client_auth_tls || trust_proxy_client_cert)
}

///|
pub fn Provider::register_dynamic_client(
  self : Provider,
  registration : ClientRegistration,
  token_hash : String,
) -> Result[Unit, ConfigError] {
  let client = registration.client
  guard !self.clients.contains(client.client_id) &&
    !self.dynamic_clients.has(store_key("client", client.client_id)) else {
    return Err(DuplicateClient(client.client_id))
  }
  guard valid_dynamic_client(client, self.trust_proxy_client_cert) else {
    return Err(InvalidClient(client.client_id))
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
  guard registration.client.client_id == client_id &&
    valid_dynamic_client(registration.client, self.trust_proxy_client_cert) else {
    return Err(InvalidClient(client_id))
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
fn registration_jwks(fields : Map[String, Json]) -> Result[Array[Jwk], String] {
  let keys : Array[Jwk] = []
  match fields.get("jwks") {
    Some(Array(items)) =>
      for item in items {
        match jwk_restore(item) {
          Some(jwk) => keys.push(jwk)
          None => return Err("jwks contains an invalid RSA key")
        }
      }
    Some(_) => return Err("jwks must be an array")
    None => ()
  }
  Ok(keys)
}

///|
/// Parse and validate RFC 7591 client metadata. `secret_hash` is supplied by the
/// host for basic/post clients; the parser never sees the plaintext secret.
pub fn parse_client_registration(
  json : Json,
  client_id : String,
  secret_hash : String?,
  jwt_secret : String?,
) -> Result[ClientRegistration, String] {
  let fields = match json {
    Object(fields) => fields
    _ => return Err("registration body must be a JSON object")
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
    None => ["authorization_code"]
  }
  let auth_method = match
    registration_optional_string(fields, "token_endpoint_auth_method") {
    Ok(Some(value)) => value
    Ok(None) => client_auth_none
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
  let jwks = match registration_jwks(fields) {
    Ok(keys) => keys
    Err(error) => return Err(error)
  }
  let tls_client_subject = match
    registration_optional_string(fields, "tls_client_auth_subject") {
    Ok(value) => value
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
  let has_code_grant = grant_types.contains("authorization_code")
  let response_types = match fields.get("response_types") {
    Some(Array(items)) =>
      match string_array(items) {
        Some(values) => values
        None => return Err("response_types must contain only strings")
      }
    Some(_) => return Err("response_types must be an array")
    None => if has_code_grant { ["code"] } else { [] }
  }
  let supported_grants = [
    "authorization_code", "refresh_token", "client_credentials", grant_type_device_code,
  ]
  let supported_responses = [
    "code", "code id_token", "code token", "code id_token token",
  ]
  guard !grant_types.is_empty() &&
    grant_types.all(item => supported_grants.contains(item)) else {
    return Err("unsupported grant_types")
  }
  guard !grant_types.contains("refresh_token") ||
    grant_types.contains("authorization_code") ||
    grant_types.contains(grant_type_device_code) else {
    return Err("refresh_token requires authorization_code or device_code")
  }
  let response_shape_ok = if has_code_grant {
    !response_types.is_empty() && !redirect_uris.is_empty()
  } else {
    response_types.is_empty()
  }
  guard response_types.all(item => supported_responses.contains(item)) &&
    response_shape_ok else {
    return Err("response_types are inconsistent with grant_types")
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
    auth_method == client_auth_private_key_jwt ||
    auth_method == client_auth_tls else {
    return Err("unsupported token_endpoint_auth_method")
  }
  let client = {
    client_id,
    redirect_uris: redirect_uris.copy(),
    scopes: scopes.copy(),
    auth_method,
    secret_hash,
    jwt_secret,
    jwks: jwks.copy(),
    tls_client_subject,
    backchannel_logout_uri,
    post_logout_redirect_uris: post_logout_redirect_uris.copy(),
    id_token_encrypted_response_alg,
    id_token_encrypted_response_enc,
  }
  guard valid_dynamic_client(client, true) else {
    return Err("client metadata does not match the authentication method")
  }
  guard valid_id_token_encryption(client) else {
    return Err("unsupported id_token encrypted response configuration")
  }
  let metadata : Map[String, Json] = {
    "client_id": Json::string(client_id),
    "redirect_uris": Json::array(redirect_uris.map(Json::string)),
    "grant_types": Json::array(grant_types.map(Json::string)),
    "response_types": Json::array(response_types.map(Json::string)),
    "token_endpoint_auth_method": Json::string(auth_method),
    "scope": Json::string(scopes.join(" ")),
  }
  if !jwks.is_empty() {
    metadata["jwks"] = Json::array(jwks.map(jwk_entry))
  }
  if tls_client_subject is Some(subject) {
    metadata["tls_client_auth_subject"] = Json::string(subject)
  }
  if backchannel_logout_uri is Some(uri) {
    metadata["backchannel_logout_uri"] = Json::string(uri)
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
  if id_token_encrypted_response_enc is Some(enc) {
    metadata["id_token_encrypted_response_enc"] = Json::string(enc)
  }
  Ok({ client, metadata: Json::object(metadata), })
}
