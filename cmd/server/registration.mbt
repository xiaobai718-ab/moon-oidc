///|
/// Dynamic client registration and management (RFC 7591/7592). The runtime
/// registry lives in the Provider; this file only handles HTTP, secrets and the
/// registration access token.
///
/// The bearer credential of an `Authorization` header, or nothing.
fn bearer_of(authorization : String) -> String? {
  if authorization.has_prefix("Bearer ") {
    Some(authorization[7:].to_owned())
  } else {
    None
  }
}

///|
fn bearer_token(req : @http.RequestHeader) -> String? {
  bearer_of(req.headers.get("Authorization").unwrap_or(""))
}

///|
fn registration_auth_method(
  json : Json,
  default~ : String = @oidc.client_auth_none,
) -> String {
  match json {
    Object(fields) =>
      match fields.get("token_endpoint_auth_method") {
        Some(String(value)) => value
        _ => default
      }
    _ => default
  }
}

///|
fn registration_secret_hash(secret : String) -> String {
  let salt = match @env.rand(16) {
    Some(bytes) => bytes
    None => abort("OS entropy unavailable")
  }
  @oidc.hash_password(secret, salt, iterations=10_000)
}

///|
fn registration_credentials(
  metadata : Json,
  auth_method : String,
  existing~ : @oidc.Client? = None,
) -> (String?, String?, String?) {
  if !@oidc.client_metadata_needs_secret(metadata, auth_method) {
    return (None, None, None)
  }
  let previous = match existing {
    Some(client) => client.jwt_secret
    None => None
  }
  let secret = previous.unwrap_or_else(random_id)
  let hash = if auth_method == @oidc.client_auth_basic ||
    auth_method == @oidc.client_auth_post {
    match existing {
      Some(client) if previous is Some(_) && client.secret_hash is Some(hash) =>
        Some(hash)
      _ => Some(registration_secret_hash(secret))
    }
  } else {
    None
  }
  (hash, Some(secret), if previous is Some(_) { None } else { Some(secret) })
}

///|
async fn registration_unauthorized(
  conn : @http.ServerConnection,
  message : String,
) -> Unit {
  send_host_response(conn, 401, "Unauthorized", extra_headers={
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "WWW-Authenticate": "Bearer realm=\"registration\"",
  })
  let error : Json = { "error": "invalid_token", "error_description": message }
  conn.write(@utf8.encode(error.stringify()))
  conn.end_response()
}

///|
async fn registration_bad_metadata(
  conn : @http.ServerConnection,
  message : String,
) -> Unit {
  respond(conn, 400, {
    "error": "invalid_client_metadata",
    "error_description": message,
  })
}

///|
async fn registration_body(conn : @http.ServerConnection) -> Json {
  let text = read_body(conn)
  @json.parse(text)
}

///|
fn registration_client_uri(
  issuer : String,
  client_id : String,
  prefix~ : String = "/reg",
) -> String {
  issuer + prefix + "/" + client_id
}

///|
fn copy_registration_fields(metadata : Json) -> Map[String, Json] {
  let source = match metadata {
    Object(fields) => fields
    _ => Map([])
  }
  let copy : Map[String, Json] = Map([])
  for key, value in source {
    copy[key] = value
  }
  copy
}

///|
fn registration_metadata_with_times(
  metadata : Json,
  client_id : String,
  issued_at : Int64,
) -> Json {
  let fields = copy_registration_fields(metadata)
  fields["client_id"] = Json::string(client_id)
  fields["client_id_issued_at"] = Json::number(issued_at.to_double())
  fields["client_secret_expires_at"] = Json::number(0.0)
  Json::object(fields)
}

///|
fn registration_response(
  metadata : Json,
  client_secret : String?,
  access_token : String?,
  issuer : String,
  client_id : String,
  prefix~ : String = "/reg",
) -> Json {
  let fields = copy_registration_fields(metadata)
  if client_secret is Some(secret) {
    fields["client_secret"] = Json::string(secret)
  }
  if access_token is Some(token) {
    fields["registration_access_token"] = Json::string(token)
  }
  fields["registration_client_uri"] = Json::string(
    registration_client_uri(issuer, client_id, prefix~),
  )
  Json::object(fields)
}

///|
/// RFC 7591 §3: a registration endpoint may be closed behind an initial access
/// token. An unset (or empty) value leaves it open, which is why the protection
/// is opt-in; once it is set, only that exact bearer credential gets through.
fn initial_access_ok(expected : String?, authorization : String) -> Bool {
  match expected {
    Some(token) if !token.is_empty() => bearer_of(authorization) == Some(token)
    _ => true
  }
}

///|
pub fn registration_initial_access_ok(req : @http.RequestHeader) -> Bool {
  initial_access_ok(
    @env.get_env_var("MOON_OIDC_INITIAL_ACCESS_TOKEN"),
    req.headers.get("Authorization").unwrap_or(""),
  )
}

///|
/// How dynamic registration authorized this request: the initial access token's
/// policy names and the bearer credential presented, if any.
fn registration_authorization(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  req : @http.RequestHeader,
) -> Result[(Array[String], String?), (Int32, String)] {
  registration_authorization_header(
    provider,
    engine,
    req.headers.get("Authorization").unwrap_or(""),
  )
}

///|
fn registration_authorization_header(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  authorization : String,
) -> Result[(Array[String], String?), (Int32, String)] {
  match provider.features().registration_initial_access_token() {
    @oidc.RegistrationInitialAccessAdapterBacked => {
      let token = match bearer_of(authorization) {
        Some(token) => token
        None => return Err((401, "initial access token not found"))
      }
      match engine.find_initial_access_token(token) {
        Ok(Some(token_record)) => {
          let policies = match token_record.policies {
            Some(names) => names
            None => []
          }
          Ok((policies, Some(token)))
        }
        Ok(None) => Err((401, "initial access token not found"))
        Err(reason) => Err((500, reason))
      }
    }
    @oidc.RegistrationInitialAccessStatic(expected) => {
      let presented = match bearer_of(authorization) {
        Some(token) => token
        None => ""
      }
      if @oidc.constant_time_string_equal(expected, presented) {
        Ok(([], Some(presented)))
      } else {
        Err((401, "invalid initial access token value"))
      }
    }
    @oidc.RegistrationInitialAccessDisabled =>
      if initial_access_ok(
          @env.get_env_var("MOON_OIDC_INITIAL_ACCESS_TOKEN"),
          authorization,
        ) {
        Ok(([], bearer_of(authorization)))
      } else {
        Err((401, "Initial access token required"))
      }
  }
}

///|
async fn registration_gate_failure(
  conn : @http.ServerConnection,
  status : Int32,
  description : String,
) -> Unit {
  if status == 401 {
    registration_unauthorized(conn, description)
  } else {
    registration_server_error(conn, description)
  }
}

///|
async fn registration_server_error(
  conn : @http.ServerConnection,
  description : String,
) -> Unit {
  send_host_response(conn, 500, "Internal Server Error", extra_headers={
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
  })
  let error : Json = {
    "error": "server_error",
    "error_description": description,
  }
  conn.write(@utf8.encode(error.stringify()))
  conn.end_response()
}

///|
/// Outcome of running the initial access / registration access token policies.
pub(all) enum RegistrationPolicyOutcome {
  RegistrationPolicyApplied(Array[String]?)
  RegistrationPolicyRejected(String)
}

///|
/// Upstream runs each named policy over the client properties before the schema
/// validates them. A policy may rewrite the map, reject with an
/// `invalid_client_metadata` reason, or replace the registration access
/// token's policies through the context. `Err` is a deployment configuration
/// problem (missing implementation), not a client error.
fn run_registration_policies(
  provider : @oidc.Provider,
  issuer : String,
  client_id : String,
  token : String?,
  policies : Array[String],
  fields : Map[String, Json],
) -> Result[RegistrationPolicyOutcome, String] {
  if policies.is_empty() {
    return Ok(RegistrationPolicyApplied(None))
  }
  let context : @oidc.RegistrationPolicyContext = {
    issuer,
    client_id,
    token,
    registration_access_token_policies: None,
  }
  for name in policies {
    let policy = match provider.registration_policy(name) {
      Some(policy) => policy
      None => return Err("policy " + name + " not configured")
    }
    match (policy.apply)(context, fields) {
      Ok(_) => ()
      Err(reason) => return Ok(RegistrationPolicyRejected(reason))
    }
  }
  Ok(RegistrationPolicyApplied(context.registration_access_token_policies))
}

///|
fn registration_event(event : String, client_id : String) -> Json {
  { "event": Json::string(event), "client_id": Json::string(client_id) }
}

///|
fn registration_access_token_event(
  client_id : String,
  policies : Array[String],
) -> Json {
  {
    "event": Json::string("registration_access_token.saved"),
    "kind": Json::string("RegistrationAccessToken"),
    "client_id": Json::string(client_id),
    "policies": Json::array(policies.map(Json::string)),
  }
}

///|
/// Read a helper document a registration named (its `jwks_uri` or
/// `sector_identifier_uri`). Server-side fetching is the obvious SSRF hole, so
/// this stays deliberately narrow: https and no fragment, one redirect-free GET,
/// and at most 64 KiB. The engine never reaches the network on its own.
async fn fetch_registration_document(
  url : String,
  provider~ : @oidc.Provider? = None,
  purpose~ : String = "",
  max_bytes~ : Int32 = 65536,
) -> Result[String, String] noraise {
  match fetch_registration_response(url, provider~, purpose~, max_bytes~) {
    Ok((text, _)) => Ok(text)
    Err(reason) => Err(reason)
  }
}

///|
async fn fetch_registration_response(
  url : String,
  provider~ : @oidc.Provider? = None,
  purpose~ : String = "",
  max_bytes~ : Int32 = 65536,
) -> Result[(String, Map[@http.CaseInsensitiveString, String]), String] noraise {
  guard url.has_prefix("https://") && !url.contains("#") else {
    return Err("is not an https URL")
  }
  match provider {
    Some(provider) =>
      match provider.fetch_adapter() {
        Some(fetch) => {
          let request : @oidc.FetchRequest = {
            url,
            http_method: "GET",
            headers: { "accept": "application/json", "user-agent": "" },
            body: b"",
            purpose,
            client_id: None,
            redirect: "manual",
            timeout_ms: 2500,
            max_response_bytes: max_bytes,
          }
          let fetched = @async.with_timeout(2500, () => fetch(request)) catch {
            _ => return Err("fetch failed or timed out")
          }
          let response = match fetched {
            Ok(response) => response
            Err(reason) => return Err(reason)
          }
          guard response.status == 200 else {
            return Err("answered " + response.status.to_string())
          }
          guard max_bytes <= 0 || response.body.length() <= max_bytes else {
            return Err("is larger than the allowed limit")
          }
          let text = @utf8.decode(response.body) catch {
            _ => return Err("is not UTF-8")
          }
          guard !text.is_empty() else { return Err("was empty") }
          let headers : Map[@http.CaseInsensitiveString, String] = Map([])
          for name, value in response.headers {
            headers[@http.CaseInsensitiveString(name)] = value
          }
          return Ok((text, headers))
        }
        None => ()
      }
    None => ()
  }
  @async.with_timeout(2500, () => {
    let (header, stream) = @http.get_stream(url, headers={
      "Accept": "application/json",
    }) catch {
      _ => return Err("could not be reached")
    }
    defer stream.close()
    if header.code != 200 {
      return Err("answered " + header.code.to_string())
    }
    // Enforce the response body limit while streaming instead of buffering first.
    let collected : Array[Byte] = []
    while true {
      let chunk = stream.read() catch { _ => return Err("could not be read") }
      match chunk {
        None => break
        Some(bytes) => {
          guard max_bytes <= 0 ||
            collected.length() + bytes.length() <= max_bytes else {
            return Err("is larger than the allowed limit")
          }
          for byte in bytes {
            collected.push(byte)
          }
        }
      }
    }
    let text = @utf8.decode(Bytes::from_array(collected)) catch {
      _ => return Err("could not be read")
    }
    guard !text.is_empty() else { return Err("was empty") }
    Ok((text, header.headers))
  }) catch {
    _ => Err("fetch failed or timed out")
  }
}

///|
struct MetadataDocumentFetch {
  lock : @async.Mutex
  mut waiters : Int32
  mut complete : Bool
}

///|
let metadata_document_locks : Map[String, MetadataDocumentFetch] = Map([])

///|
/// OAuth Client ID Metadata Document (draft-03): when a client_id is an https
/// URL and the feature is enabled, read the document and register a dynamic
/// client for it. Fetch or validation failures leave the client unknown, like
/// any other unusable client identifier.
async fn ensure_client_id_metadata_client(
  provider : @oidc.Provider,
  client_id : String,
) -> Unit noraise {
  if provider.client(client_id) is Some(_) {
    return
  }
  if !provider.features().client_id_metadata_document() {
    return
  }
  if !provider.metadata_document_fetch_allowed(client_id) {
    return
  }
  let pending = metadata_document_locks.get_or_init(client_id, () => {
    lock: @async.Mutex::Mutex(),
    waiters: 0,
    complete: false,
  })
  pending.waiters += 1
  pending.lock.acquire()
  defer {
    pending.complete = true
    pending.waiters -= 1
    pending.lock.release()
    if pending.waiters == 0 {
      metadata_document_locks.remove(client_id)
    }
  }
  if pending.complete {
    return
  }
  // Another request may have filled the cache while this request was waiting.
  if provider.client(client_id) is Some(_) {
    return
  }
  let (text, headers) = match
    fetch_registration_response(
      client_id,
      provider=Some(provider),
      purpose="client_id metadata document",
      max_bytes=provider.fetch_response_body_limit(
        "client_id metadata document",
      ),
    ) {
    Ok(response) => response
    Err(_) => return
  }
  let json = @json.parse(text) catch { _ => return }
  match @oidc.validate_client_id_metadata_document(json, client_id) {
    Ok(_) => ()
    Err(_) => return
  }
  let json = match provider.resolve_client_metadata_choices(json, cimd=true) {
    Ok(json) => json
    Err(_) => return
  }
  let parsed = match
    @oidc.parse_client_registration(
      json,
      client_id,
      None,
      None,
      supported_response_types=provider.response_types(),
      extra_client_metadata=provider.extra_client_metadata(),
      source=@oidc.ClientMetadataSource::Registration,
      subject_types=provider.subject_types(),
      enabled_jwa=provider.enabled_jwa(),
      default_auth_method=provider.client_defaults().token_endpoint_auth_method,
      default_response_types=provider.client_defaults().response_types,
      default_grant_types=provider.client_defaults().grant_types,
      features=provider.features(),
      mtls_enabled=provider.mtls_options() is Some(_) ||
        provider.trust_proxy_certificates(),
      certificate_bound_access_tokens=provider.cert_bound_tokens(),
      client_defaults=provider.client_defaults(),
    ) {
    Ok(parsed) => parsed
    Err(_) => return
  }
  // Metadata-discovered clients are ephemeral, with HTTP expiry and bounded LRU;
  // they must never be persisted as indefinitely registered clients.
  provider.cache_metadata_document_client(
    parsed.client,
    cache_control=headers.get("Cache-Control"),
    expires=headers.get("Expires"),
  )
}

///|
async fn handle_register(
  conn : @http.ServerConnection,
  provider : @oidc.Provider,
  req : @http.RequestHeader,
  now : Int64,
  engine : @oidc.AuthorizationServer,
  state_path : String,
) -> Unit {
  let (initial_policies, initial_token) = match
    registration_authorization(provider, engine, req) {
    Ok(result) => result
    Err((status, description)) => {
      registration_gate_failure(conn, status, description)
      return
    }
  }
  let json = registration_body(conn) catch {
    _ => {
      registration_bad_metadata(conn, "Malformed registration JSON")
      return
    }
  }
  let json = match provider.resolve_client_metadata_choices(json) {
    Ok(json) => json
    Err(reason) => {
      registration_bad_metadata(conn, reason)
      return
    }
  }
  // RFC 7591 §2: helper documents are read here, before the metadata is parsed,
  // so the parser only ever sees data.
  let documents : Map[String, String] = Map([])
  for url in @oidc.registration_fetch_targets(json) {
    let purpose = match json {
      Object(fields) =>
        if fields.get("jwks_uri") == Some(Json::string(url)) {
          "jwks_uri"
        } else if fields.get("sector_identifier_uri") == Some(Json::string(url)) {
          "sector_identifier_uri"
        } else {
          ""
        }
      _ => ""
    }
    let limit = if purpose.is_empty() {
      -1
    } else {
      provider.fetch_response_body_limit(purpose)
    }
    match
      fetch_registration_document(
        url,
        provider=Some(provider),
        purpose~,
        max_bytes=limit,
      ) {
      Ok(document) => documents[url] = document
      Err(reason) => {
        registration_bad_metadata(
          conn,
          "The registration document " + url + " " + reason,
        )
        return
      }
    }
  }
  let mut client_id = random_id()
  while provider.client(client_id) is Some(_) {
    client_id = random_id()
  }
  let auth_method = registration_auth_method(
    json,
    default=provider.client_defaults().token_endpoint_auth_method,
  )
  let (secret_hash, client_secret, _) = registration_credentials(
    json, auth_method,
  )
  let mut rat_policies = initial_policies.copy()
  let json = if !initial_policies.is_empty() {
    let fields = copy_registration_fields(json)
    match
      run_registration_policies(
        provider,
        provider.issuer(),
        client_id,
        initial_token,
        initial_policies,
        fields,
      ) {
      Err(reason) => {
        registration_server_error(conn, reason)
        return
      }
      Ok(RegistrationPolicyRejected(reason)) => {
        registration_bad_metadata(conn, reason)
        return
      }
      Ok(RegistrationPolicyApplied(replacement_policies)) => {
        match replacement_policies {
          Some(policies) => rat_policies = policies
          None => ()
        }
        Json::object(fields)
      }
    }
  } else {
    json
  }
  if !rat_policies.is_empty() {
    match provider.validate_registration_policies(rat_policies) {
      Ok(_) => ()
      Err(reason) => {
        registration_server_error(conn, reason)
        return
      }
    }
  }
  let parsed = match
    @oidc.parse_client_registration(
      json,
      client_id,
      secret_hash,
      client_secret,
      documents~,
      extra_client_metadata=provider.extra_client_metadata(),
      source=@oidc.ClientMetadataSource::Registration,
      subject_types=provider.subject_types(),
      enabled_jwa=provider.enabled_jwa(),
      default_auth_method=provider.client_defaults().token_endpoint_auth_method,
      default_response_types=provider.client_defaults().response_types,
      default_grant_types=provider.client_defaults().grant_types,
      features=provider.features(),
      mtls_enabled=provider.mtls_options() is Some(_) ||
        provider.trust_proxy_certificates(),
      certificate_bound_access_tokens=provider.cert_bound_tokens(),
      client_defaults=provider.client_defaults(),
    ) {
    Ok(parsed) => parsed
    Err(message) => {
      registration_bad_metadata(conn, message)
      return
    }
  }
  let access_token = random_id()
  let metadata = registration_metadata_with_times(
    parsed.metadata,
    client_id,
    now,
  )
  let registration : @oidc.ClientRegistration = {
    client: parsed.client,
    metadata,
  }
  match
    provider.register_dynamic_client(
      registration,
      registration_secret_hash(access_token),
      policies=rat_policies,
    ) {
    Err(error) => registration_bad_metadata(conn, error.message())
    Ok(_) => {
      provider.emit(
        "registration_access_token.saved",
        registration_access_token_event(client_id, rat_policies),
      )
      provider.emit(
        "registration_create.success",
        registration_event("registration_create.success", client_id),
      )
      persist_state(engine, state_path)
      respond(
        conn,
        201,
        registration_response(
          metadata,
          client_secret,
          Some(access_token),
          provider.issuer(),
          client_id,
          prefix=provider.routes().registration(),
        ),
      )
    }
  }
}

///|
async fn handle_registration_get(
  conn : @http.ServerConnection,
  provider : @oidc.Provider,
  client_id : String,
) -> Unit {
  match provider.registration_metadata(client_id) {
    Some(metadata) =>
      respond(
        conn,
        200,
        registration_response(
          metadata,
          None,
          None,
          provider.issuer(),
          client_id,
          prefix=provider.routes().registration(),
        ),
      )
    None => respond(conn, 404, { "error": "not_found" })
  }
}

///|
async fn handle_registration_put(
  conn : @http.ServerConnection,
  provider : @oidc.Provider,
  client_id : String,
  now : Int64,
  engine : @oidc.AuthorizationServer,
  state_path : String,
) -> Unit {
  let existing = match provider.client(client_id) {
    Some(client) => client
    None => {
      respond(conn, 404, { "error": "not_found" })
      return
    }
  }
  let json = registration_body(conn) catch {
    _ => {
      registration_bad_metadata(conn, "Malformed registration JSON")
      return
    }
  }
  let json = match provider.resolve_client_metadata_choices(json) {
    Ok(json) => json
    Err(reason) => {
      registration_bad_metadata(conn, reason)
      return
    }
  }
  let auth_method = registration_auth_method(
    json,
    default=provider.client_defaults().token_endpoint_auth_method,
  )
  let (secret_hash, client_secret, new_secret) = registration_credentials(
    json,
    auth_method,
    existing=Some(existing),
  )
  let stored_policies = provider.registration_client_policies(client_id)
  let json = if !stored_policies.is_empty() {
    let fields = copy_registration_fields(json)
    match
      run_registration_policies(
        provider,
        provider.issuer(),
        client_id,
        None,
        stored_policies,
        fields,
      ) {
      Err(reason) => {
        registration_server_error(conn, reason)
        return
      }
      Ok(RegistrationPolicyRejected(reason)) => {
        registration_bad_metadata(conn, reason)
        return
      }
      Ok(RegistrationPolicyApplied(_)) => Json::object(fields)
    }
  } else {
    json
  }
  let parsed = match
    @oidc.parse_client_registration(
      json,
      client_id,
      secret_hash,
      client_secret,
      extra_client_metadata=provider.extra_client_metadata(),
      source=@oidc.ClientMetadataSource::Update,
      subject_types=provider.subject_types(),
      enabled_jwa=provider.enabled_jwa(),
      default_auth_method=provider.client_defaults().token_endpoint_auth_method,
      default_response_types=provider.client_defaults().response_types,
      default_grant_types=provider.client_defaults().grant_types,
      features=provider.features(),
      mtls_enabled=provider.mtls_options() is Some(_) ||
        provider.trust_proxy_certificates(),
      certificate_bound_access_tokens=provider.cert_bound_tokens(),
      client_defaults=provider.client_defaults(),
    ) {
    Ok(parsed) => parsed
    Err(message) => {
      registration_bad_metadata(conn, message)
      return
    }
  }
  let issued_at = match provider.registration_metadata(client_id) {
    Some({ "client_id_issued_at": Number(value, ..), .. }) => value.to_int64()
    _ => now
  }
  let metadata = registration_metadata_with_times(
    parsed.metadata,
    client_id,
    issued_at,
  )
  let registration : @oidc.ClientRegistration = {
    client: parsed.client,
    metadata,
  }
  match provider.update_dynamic_client(client_id, registration) {
    Err(error) => registration_bad_metadata(conn, error.message())
    Ok(_) => {
      let rotated_token = if provider
        .features()
        .registration_rotate_access_token() {
        let token = random_id()
        if provider.rotate_registration_access_token(
            client_id,
            registration_secret_hash(token),
          ) {
          Some(token)
        } else {
          None
        }
      } else {
        None
      }
      match rotated_token {
        Some(_) =>
          provider.emit(
            "registration_access_token.saved",
            registration_access_token_event(
              client_id,
              provider.registration_client_policies(client_id),
            ),
          )
        None => ()
      }
      provider.emit(
        "registration_update.success",
        registration_event("registration_update.success", client_id),
      )
      persist_state(engine, state_path)
      respond(
        conn,
        200,
        registration_response(
          metadata,
          new_secret,
          rotated_token,
          provider.issuer(),
          client_id,
          prefix=provider.routes().registration(),
        ),
      )
    }
  }
}

///|
async fn handle_registration_delete(
  conn : @http.ServerConnection,
  provider : @oidc.Provider,
  client_id : String,
  engine : @oidc.AuthorizationServer,
  state_path : String,
) -> Unit {
  if provider.delete_dynamic_client(client_id) {
    provider.emit(
      "registration_delete.success",
      registration_event("registration_delete.success", client_id),
    )
    persist_state(engine, state_path)
    send_host_response(conn, 204, "No Content", extra_headers={
      "Cache-Control": "no-store",
      "Connection": "close",
    })
    conn.end_response()
  } else {
    respond(conn, 404, { "error": "not_found" })
  }
}

///|
async fn handle_registration_manage(
  conn : @http.ServerConnection,
  provider : @oidc.Provider,
  req : @http.RequestHeader,
  client_id : String,
  now : Int64,
  engine : @oidc.AuthorizationServer,
  state_path : String,
) -> Unit {
  let token = match bearer_token(req) {
    Some(token) => token
    None => {
      registration_unauthorized(conn, "Registration access token required")
      return
    }
  }
  guard provider.verify_registration_token(client_id, token) else {
    registration_unauthorized(conn, "Invalid registration access token")
    return
  }
  let stored_policies = provider.registration_client_policies(client_id)
  if !stored_policies.is_empty() {
    match provider.validate_registration_policies(stored_policies) {
      Ok(_) => ()
      Err(reason) => {
        registration_server_error(conn, reason)
        return
      }
    }
  }
  match req.meth {
    Get => handle_registration_get(conn, provider, client_id)
    Put =>
      handle_registration_put(
        conn, provider, client_id, now, engine, state_path,
      )
    Delete =>
      handle_registration_delete(conn, provider, client_id, engine, state_path)
    _ => respond(conn, 404, { "error": "not_found" })
  }
}
