///|
/// Look up a registered client, which hosts use to show the requesting
/// application on the consent page.
pub fn Provider::client(self : Provider, client_id : String) -> Client? {
  match self.clients.get(client_id) {
    Some(client) => Some(client)
    None =>
      match (self.dynamic_clients.get)(store_key("client", client_id)) {
        Some(record) => client_restore(record)
        None => self.metadata_document_cache.get(client_id)
      }
  }
}

///|
/// Upstream `Client#includeSid()`: a `sid` claim belongs in this client's ID
/// Tokens only when it registered a backchannel logout URI *and* asked for the
/// session identifier (`backchannel_logout_session_required`).
pub fn Client::include_sid(self : Client) -> Bool {
  self.backchannel_logout_uri is Some(_) &&
  self.backchannel_logout_session_required
}

///|
/// Supported client authentication methods. Public clients use `none`;
/// confidential clients use a shared secret (HTTP Basic, form field or HS256
/// assertion), a registered private key (RS256 assertion), or a trusted-proxy
/// client certificate.
pub let client_auth_none : String = "none"

///|
pub let client_auth_basic : String = "client_secret_basic"

///|
pub let client_auth_post : String = "client_secret_post"

///|
/// A client proves its identity with a JWT signed by a shared key (HS256) or by
/// its registered private key (RS256).
pub let client_auth_secret_jwt : String = "client_secret_jwt"

///|
pub let client_auth_private_key_jwt : String = "private_key_jwt"

///|
/// A client authenticates by a client certificate whose subject the deployment's
/// trusted proxy forwards. This method is refused unless the host explicitly
/// enables `trust_proxy_client_cert`.
pub let client_auth_tls : String = "tls_client_auth"

///|
/// Attestation-Based Client Authentication: a Client Attestation JWT plus a
/// separate Client Attestation PoP JWT.
pub let client_auth_attest_jwt : String = "attest_jwt_client_auth"

///|
/// Attestation-Based Client Authentication in combined mode: the proof of
/// possession is the request's DPoP proof.
pub let client_auth_attest_jwt_dpop : String = "attest_jwt_client_auth_dpop"

///|
/// The only assertion type this server accepts for client authentication.
pub let client_assertion_type_jwt : String = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

///|
/// FAPI-style tightening: only asymmetric client authentication is accepted, so a
/// deployment cannot be talked into a shared secret or an unauthenticated public
/// client. `tls_client_auth` still needs the trusted-proxy header, which the
/// caller has already checked.
fn fapi_client_auth(auth_method : String) -> Bool {
  auth_method == client_auth_private_key_jwt ||
  auth_method == client_auth_tls ||
  auth_method == "self_signed_tls_client_auth"
}

///|
/// How a deployment enforces its security profile. `fapi` turns on the rules this
/// engine can decide on its own: asymmetric client authentication, the plain code
/// response type, and sender-constrained access tokens. PAR-only requests and
/// certificate-bound refresh tokens are the *host's* half of the profile and are
/// documented in `docs/CONFORMANCE.md`.
pub fn Provider::fapi(self : Provider) -> Bool {
  self.fapi
}

///|
/// The active FAPI profile ("1.0 Final" or "2.0"), or None when FAPI is off.
pub fn Provider::fapi_profile(self : Provider) -> String? {
  self.fapi_profile
}

///|
/// A confidential client must carry exactly the credential record its method
/// uses; a public client must carry none. Anything else is a configuration error
/// rather than a client that silently falls back to no authentication.
fn valid_client_auth(client : Client) -> Bool {
  let has_password_hash = match client.secret_hash {
    Some(hash) => hash.has_prefix("pbkdf2-sha256$")
    None => false
  }
  let has_jwt_secret = match client.jwt_secret {
    Some(key) => !key.is_empty()
    None => false
  }
  let has_tls_subject = match client.tls_client_subject {
    Some(subject) => !subject.is_empty()
    None => false
  }
  if client.jwt_secret is Some(_) && !has_jwt_secret {
    return false
  }
  match client.auth_method {
    "none" => client.secret_hash is None && client.tls_client_subject is None
    "client_secret_basic" | "client_secret_post" =>
      has_password_hash && client.tls_client_subject is None
    "client_secret_jwt" =>
      client.secret_hash is None &&
      has_jwt_secret &&
      client.tls_client_subject is None
    "private_key_jwt" | "self_signed_tls_client_auth" =>
      client.secret_hash is None &&
      !client.jose_public_keys().is_empty() &&
      client.jwks.all(valid_jwk) &&
      client.tls_client_subject is None
    "tls_client_auth" =>
      client.secret_hash is None &&
      (has_tls_subject || client.tls_subject_selector is Some(_))
    "attest_jwt_client_auth" | "attest_jwt_client_auth_dpop" =>
      client.secret_hash is None &&
      client.tls_client_subject is None &&
      client.jwks.all(valid_jwk)
    _ => false
  }
}

///|
/// Authenticate a client at a token, revocation or introspection endpoint. The
/// credential must match the registered method: no credential for `none`, the
/// password (or HS256 key) for secret methods, a verified assertion for JWT
/// methods, and a trusted-proxy subject for `tls_client_auth`. Failures are
/// `invalid_client` so the host can answer 401 per RFC 6749.
pub fn Provider::authenticate_client(
  self : Provider,
  client_id : String,
  secret~ : String? = None,
  assertion~ : String? = None,
  assertion_type~ : String? = None,
  tls_subject~ : String? = None,
  tls_context~ : MtlsContext? = None,
  attestation~ : String? = None,
  attestation_pop~ : String? = None,
  dpop_jkt~ : String? = None,
  dpop_proof~ : String? = None,
  audience~ : String = "",
  now~ : Int64 = 0,
  remember~ : Bool = true,
) -> Result[Client, OAuthError] {
  let client = match self.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  let failed = Err(
    oauth_error("invalid_client", "Client authentication failed"),
  )
  let authenticated : Result[Client, OAuthError] = match client.auth_method {
    "none" =>
      match (secret, assertion) {
        (None, None) => Ok(client)
        _ =>
          Err(
            oauth_error(
              "invalid_client", "Public clients must not send a credential",
            ),
          )
      }
    "client_secret_basic" | "client_secret_post" =>
      match (secret, client.secret_hash, assertion) {
        (Some(secret), Some(hash), None) if verify_password(secret, hash) =>
          Ok(client)
        _ => failed
      }
    "client_secret_jwt" | "private_key_jwt" =>
      match (secret, assertion, assertion_type) {
        (None, Some(assertion), Some(assertion_type)) if assertion_type ==
          client_assertion_type_jwt =>
          match
            verify_client_assertion(
              client,
              assertion,
              audience,
              self.issuer,
              now,
              allowed_algs=self.enabled_jwa.client_auth_signing_alg_values(),
              clock_tolerance=self.clock_tolerance,
              require_issuer_audience=self.fapi_profile == Some("2.0"),
            ) {
            Some(claims) =>
              if remember {
                if self.remember_assertion(client_id, claims, now) {
                  Ok(client)
                } else {
                  failed
                }
              } else if self.assertion_replayed(client_id, claims.jti, now) {
                failed
              } else {
                Ok(client)
              }
            None => failed
          }
        _ => failed
      }
    "self_signed_tls_client_auth" =>
      match (secret, assertion, self.mtls) {
        (None, None, Some(options)) if options.authenticate(client, tls_context) =>
          Ok(client)
        _ => failed
      }
    "tls_client_auth" if tls_context is Some(_) =>
      match (secret, assertion, self.mtls) {
        (None, None, Some(options)) if options.authenticate(client, tls_context) =>
          Ok(client)
        _ => failed
      }
    "tls_client_auth" =>
      match (secret, assertion, tls_subject, client.tls_client_subject) {
        (None, None, Some(presented), Some(expected)) if self.trust_proxy_client_cert &&
          presented == expected => Ok(client)
        _ => failed
      }
    "attest_jwt_client_auth" =>
      match (secret, assertion) {
        (None, None) =>
          if self.features.attest_client_auth() && attestation_pop is Some(_) {
            match
              self.validate_client_attestation(
                client,
                attestation,
                attestation_pop,
                dpop_jkt,
                dpop_proof,
                signal=false,
                now~,
              ) {
              Ok(_) => Ok(client)
              Err(error) => Err(error)
            }
          } else {
            failed
          }
        _ => failed
      }
    "attest_jwt_client_auth_dpop" =>
      match (secret, assertion) {
        (None, None) =>
          if self.features.attest_client_auth() &&
            attestation_pop is None &&
            dpop_proof is Some(_) {
            match
              self.validate_client_attestation(
                client,
                attestation,
                attestation_pop,
                dpop_jkt,
                dpop_proof,
                signal=false,
                now~,
              ) {
              Ok(_) => Ok(client)
              Err(error) => Err(error)
            }
          } else {
            failed
          }
        _ => failed
      }
    _ => failed
  }
  match authenticated {
    Err(error) => Err(error)
    Ok(client) => {
      let is_attest_method = client.auth_method == client_auth_attest_jwt ||
        client.auth_method == client_auth_attest_jwt_dpop
      let has_attestation = attestation is Some(_) || attestation_pop is Some(_)
      let signal_mode = self.features.attest_additional_security_signal()
      if !is_attest_method &&
        has_attestation &&
        (!self.features.attest_client_auth() || signal_mode == "false") {
        Err(
          oauth_error(
            "invalid_request", "client authentication must only be provided using one mechanism",
          ),
        )
      } else if !is_attest_method &&
        self.features.attest_client_auth() &&
        (
          signal_mode == "required" ||
          (signal_mode == "optional" && has_attestation)
        ) {
        match
          self.validate_client_attestation(
            client,
            attestation,
            attestation_pop,
            dpop_jkt,
            dpop_proof,
            signal=true,
            now~,
          ) {
          Ok(_) => Ok(client)
          Err(error) => Err(error)
        }
      } else {
        Ok(client)
      }
    }
  }
}

///|
/// Whether this assertion id was already recorded and has not expired yet.
fn Provider::assertion_replayed(
  self : Provider,
  client_id : String,
  jti : String,
  now : Int64,
) -> Bool {
  match self.assertion_replays.get(client_id + "|" + jti) {
    Some(expires) if expires > now => true
    _ => false
  }
}

///|
/// Record a verified assertion id so it cannot be presented twice. The cache is
/// bounded; an expired replay entry is dropped before the new one is stored.
fn Provider::remember_assertion(
  self : Provider,
  client_id : String,
  claims : AssertionClaims,
  now : Int64,
) -> Bool {
  let key = client_id + "|" + claims.jti
  match self.assertion_replays.get(key) {
    Some(expires) if expires > now => return false
    _ => ()
  }
  if self.assertion_replays.length() >= 1024 {
    for (stored, expires) in self.assertion_replays.to_array() {
      if expires <= now {
        self.assertion_replays.remove(stored)
        self.emit(
          "replay_detection.destroyed",
          Json::object({
            "event": Json::string("replay_detection.destroyed"),
            "iss": Json::string(self.issuer),
            "jti": Json::string(stored),
          }),
        )
      }
    }
    guard self.assertion_replays.length() < 1024 else { return false }
  }
  self.assertion_replays[key] = claims.expires
  self.emit(
    "replay_detection.saved",
    Json::object({
      "event": Json::string("replay_detection.saved"),
      "iss": Json::string(self.issuer),
      "jti": Json::string(key),
    }),
  )
  true
}

///|
/// Whether a registered public key has usable RSA public numbers.
fn valid_jwk(jwk : Jwk) -> Bool {
  guard !jwk.kid.is_empty() && !jwk.n.is_empty() && !jwk.e.is_empty() else {
    return false
  }
  let modulus = decode_b64url(jwk.n) catch { _ => return false }
  let exponent = decode_b64url(jwk.e) catch { _ => return false }
  let key = @rsa.PublicKey::new(modulus, exponent) catch { _ => return false }
  ignore(key)
  true
}

///|
/// The client authentication methods this configuration supports (upstream
/// `clientAuthMethods`).
pub fn Provider::client_auth_methods(self : Provider) -> Array[String] {
  self.client_auth_methods_config.copy()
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

///|
/// RFC 8707 §2: a resource indicator is an absolute URI without a fragment. This
/// profile accepts `https` URLs and `urn:` URNs, which is what resource servers
/// in front of an OIDC deployment actually publish.
fn valid_resource_uri(value : String) -> Bool {
  guard !value.is_empty() && !value.contains("#") else { return false }
  guard !value.contains(" ") && !value.contains("\t") else { return false }
  if value.has_prefix("urn:") {
    value.length() > 4
  } else {
    value.has_prefix("https://") && value.length() > 8
  }
}

///|
/// RFC 8707 §2: one request may name more than one resource server. The list is
/// deduplicated in request order, and every entry must be an absolute URI this
/// deployment registered — one unknown entry rejects the whole request rather
/// than quietly minting a narrower token than the client asked for.
fn normalize_resources(
  provider : Provider,
  values : Array[String],
  client_id~ : String? = None,
) -> Result[Array[String], OAuthError] {
  if !provider.features().resource_indicators() {
    return Ok([])
  }
  let values = if values.is_empty() {
    match (provider.default_resource, client_id) {
      (Some(select), Some(id)) =>
        match provider.client(id) {
          Some(client) =>
            match select(client, None) {
              Ok(Some(resource)) => [resource]
              Ok(None) => []
              Err(error) => return Err(error)
            }
          None => []
        }
      _ => []
    }
  } else {
    values
  }
  for value in values {
    guard valid_resource_uri(value) else {
      return Err(oauth_error("invalid_target", "Invalid resource indicator"))
    }
    let allowed = if provider.resource_server_resolver is Some(_) {
      match client_id {
        Some(id) =>
          match provider.resource_server_info(value, id) {
            Ok(_) => true
            Err(error) => return Err(error)
          }
        None => false
      }
    } else {
      provider.accepts_resource(value)
    }
    guard valid_resource_uri(value) && allowed else {
      return Err(
        oauth_error(
          "invalid_target", "Unsupported or malformed resource indicator",
        ),
      )
    }
  }
  Ok(unique_resources(values))
}

///|
/// A resource list with duplicates and request order removed, which is the set a
/// grant actually names.
fn unique_resources(values : Array[String]) -> Array[String] {
  let unique : Array[String] = []
  for value in values {
    if !unique.contains(value) {
      unique.push(value)
    }
  }
  unique
}

///|
/// The `aud` member of a token minted for these resources (RFC 7519 §4.1.3): the
/// client itself is the audience when the grant names no resource server, a
/// string when it names one, and an array of strings when it names several.
fn audience_claim(resources : Array[String], fallback : String) -> Json {
  match resources {
    [] => Json::string(fallback)
    [only] => Json::string(only)
    several => Json::array(several.map(Json::string))
  }
}

///|
/// Write a resource list into a snapshot or store record. One resource stays a
/// string so documents written before multi-resource support restore unchanged.
fn write_resources(
  fields : Map[String, Json],
  resources : Array[String],
) -> Unit {
  match resources {
    [] => ()
    [only] => fields["resource"] = Json::string(only)
    several => fields["resource"] = Json::array(several.map(Json::string))
  }
}

///|
/// Read a resource list back from a snapshot or store record, accepting both the
/// single string older documents carry and the array a multi-resource grant
/// writes. A malformed member yields no resources, matching how this field has
/// always been tolerated.
fn read_resources(json : Json) -> Array[String] {
  match json {
    { "resource": String(value), .. } => [value]
    { "resource": Array(items), .. } => {
      let values : Array[String] = []
      for item in items {
        guard item is String(value) else { return [] }
        values.push(value)
      }
      values
    }
    _ => []
  }
}

///|
/// The content-encryption algorithms this build seals tokens with. RFC 7518
/// names four of them; a client that already speaks CBC-HMAC should not be turned
/// away for want of a second AEAD.
fn id_token_encryption_enc_values() -> Array[String] {
  [
    "A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
  ]
}

///|
/// The key-management algorithms this build can seal a token with. `RSA1_5` is
/// refused on purpose: its padding oracle is the reason `RSA-OAEP` exists.
fn token_encryption_alg_values() -> Array[String] {
  supported_jwe_key_algorithms()
}

///|
/// One encrypted response shape shared by ID Tokens, UserInfo and introspection:
/// a supported key-management algorithm, a supported content-encryption algorithm
/// and a registered key to encrypt to.
fn valid_encrypted_response(
  alg : String?,
  enc : String?,
  jwks : Array[Jwk],
  client~ : Client? = None,
  alg_values~ : Array[String] = token_encryption_alg_values(),
  enc_values~ : Array[String] = id_token_encryption_enc_values(),
) -> Bool {
  match alg {
    None => enc is None
    Some(alg) => {
      let enc_ok = match enc {
        None => true
        Some(enc) => enc_values.contains(enc)
      }
      alg_values.contains(alg) &&
      enc_ok &&
      (match client {
        Some(client) =>
          client.encryption_key(alg, enc.unwrap_or("A128CBC-HS256")) is Ok(_)
        None => !jwks.is_empty()
      })
    }
  }
}

///|
/// RFC 7662 §2.1: a client may require its introspection answers signed, and the
/// algorithm has to be one this build signs with — otherwise the deployment would
/// have to pretend, or quietly answer in plain JSON to a client that asked for a
/// signature.
fn valid_introspection_signing(
  client : Client,
  enabled~ : EnabledJwa = EnabledJwa::default(),
) -> Bool {
  let signed_ok = match client.introspection_signed_response_alg {
    None => true
    Some(alg) => enabled.introspection_signing_alg_values().contains(alg)
  }
  guard signed_ok else { return false }
  match client.introspection_encrypted_response_alg {
    None => client.introspection_encrypted_response_enc is None
    Some(_) =>
      valid_encrypted_response(
        client.introspection_encrypted_response_alg,
        client.introspection_encrypted_response_enc,
        client.jwks,
        client=Some(client),
        alg_values=enabled.introspection_encryption_alg_values(),
        enc_values=enabled.introspection_encryption_enc_values(),
      )
  }
}

///|
/// OIDC Core 5.2: an encrypted ID Token needs an algorithm this build can seal
/// with and a registered asymmetric key to seal it to.
fn valid_id_token_encryption(
  client : Client,
  enabled~ : EnabledJwa = EnabledJwa::default(),
) -> Bool {
  valid_encrypted_response(
    client.id_token_encrypted_response_alg,
    client.id_token_encrypted_response_enc,
    client.jwks,
    client=Some(client),
    alg_values=enabled.id_token_encryption_alg_values(),
    enc_values=enabled.id_token_encryption_enc_values(),
  )
}

///|
/// OIDC Core 5.3.2: a signed UserInfo response names an algorithm this build
/// signs with; an encrypted one also needs its signed form and the client's key.
fn valid_userinfo_response(
  client : Client,
  enabled~ : EnabledJwa = EnabledJwa::default(),
) -> Bool {
  let signed_ok = match client.userinfo_signed_response_alg {
    None => true
    Some(alg) => enabled.userinfo_signing_alg_values().contains(alg)
  }
  guard signed_ok else { return false }
  match client.userinfo_encrypted_response_alg {
    None => client.userinfo_encrypted_response_enc is None
    Some(_) =>
      client.userinfo_signed_response_alg is Some(_) &&
      valid_encrypted_response(
        client.userinfo_encrypted_response_alg,
        client.userinfo_encrypted_response_enc,
        client.jwks,
        client=Some(client),
        alg_values=enabled.userinfo_encryption_alg_values(),
        enc_values=enabled.userinfo_encryption_enc_values(),
      )
  }
}

///|
/// Register a listener for one protocol event (upstream `provider.on`).
/// Registrations chain, so `provider.on(a, f).on(b, g)` works as upstream.
pub fn Provider::on(
  self : Provider,
  event : String,
  listener : EventListener,
) -> Provider {
  match self.listeners.get(event) {
    Some(existing) => existing.push(listener)
    None => {
      let fresh : Array[EventListener] = [listener]
      self.listeners[event] = fresh
    }
  }
  self
}

///|
/// Emit one protocol event to the listeners registered for it.
pub fn Provider::emit(self : Provider, event : String, payload : Json) -> Unit {
  match self.listeners.get(event) {
    Some(listeners) =>
      for listener in listeners {
        listener(payload)
      }
    None => ()
  }
}

///|
/// Emit one endpoint error event (for example `grant.error` or
/// `authorization.error`) with the OAuth error fields and optional client id.
pub fn Provider::emit_endpoint_error(
  self : Provider,
  endpoint : String,
  error : OAuthError,
  client_id~ : String? = None,
) -> Unit {
  let event = endpoint + ".error"
  let data : Map[String, Json] = {
    "event": Json::string(event),
    "error": Json::string(error.error),
    "error_description": Json::string(error.error_description),
  }
  match client_id {
    Some(client_id) => data["client_id"] = Json::string(client_id)
    None => ()
  }
  self.emit(event, Json::object(data))
}

///|
/// Remove every listener registered for one event.
pub fn Provider::off(self : Provider, event : String) -> Unit {
  ignore(self.listeners.remove(event))
}

///|
/// The cookie configuration this deployment uses (upstream `configuration.cookies`).
pub fn Provider::cookies(self : Provider) -> Cookies {
  self.cookies
}

///|
/// Whether POST is mounted on the authorization and end-session endpoints
/// (upstream `configuration.enableHttpPostMethods`).
pub fn Provider::enable_http_post_methods(self : Provider) -> Bool {
  self.enable_http_post_methods
}

///|
/// The configured cookie name for `session`, `interaction` or `resume`
/// (upstream `provider.cookieName`), or None for an unknown kind.
pub fn Provider::cookie_name(self : Provider, kind : String) -> String? {
  self.cookies.name(kind)
}

///|
/// One `response_type` value in the canonical form upstream `checkResponseTypes`
/// stores: parts deduplicated and ordered `code`, `id_token`, `token`, with `none`
/// alone. None when the value is not a response type this profile serves: an
/// unknown part, `none` combined with anything, or a bare `token`.
fn canonical_response_type(value : String) -> String? {
  let mut has_code = false
  let mut has_id_token = false
  let mut has_token = false
  let mut has_none = false
  let mut parts = 0
  for part in value.split(" ") {
    match part.to_owned() {
      "code" =>
        if !has_code {
          has_code = true
          parts += 1
        }
      "id_token" =>
        if !has_id_token {
          has_id_token = true
          parts += 1
        }
      "token" =>
        if !has_token {
          has_token = true
          parts += 1
        }
      "none" =>
        if !has_none {
          has_none = true
          parts += 1
        }
      _ => return None
    }
  }
  guard parts > 0 else { return None }
  guard !has_none || parts == 1 else { return None }
  guard !has_token || parts > 1 else { return None }
  let ordered : Array[String] = []
  if has_code {
    ordered.push("code")
  }
  if has_id_token {
    ordered.push("id_token")
  }
  if has_token {
    ordered.push("token")
  }
  if has_none {
    ordered.push("none")
  }
  Some(ordered.join(" "))
}

///|
/// Validate and canonicalize a list of response types (upstream
/// `configuration.responseTypes` and client metadata `response_types`).
fn canonical_response_types(
  values : Array[String],
) -> Result[Array[String], String] {
  let accepted : Array[String] = []
  for value in values {
    match canonical_response_type(value) {
      Some(canonical) =>
        if !accepted.contains(canonical) {
          accepted.push(canonical)
        }
      None => return Err("unsupported response type: " + value)
    }
  }
  Ok(accepted)
}

///|
/// The response types one client may request: its own registered subset of the
/// deployment's configured set. An explicit empty list stays empty: it does not
/// mean "every configured response type" (upstream client_schema.js).
fn restrict_client_response_types(
  client : Client,
  supported : Array[String],
) -> Result[Array[String], String] {
  let accepted : Array[String] = []
  for value in client.response_types {
    match canonical_response_type(value) {
      Some(canonical) =>
        if supported.contains(canonical) {
          if !accepted.contains(canonical) {
            accepted.push(canonical)
          }
        } else {
          return Err("client response type is not configured: " + value)
        }
      None => return Err("unsupported client response type: " + value)
    }
  }
  Ok(accepted)
}

///|
/// Upstream client_schema.js: grant_types follows the response types. A code
/// response type requires the authorization_code grant, an id_token/token
/// response type requires implicit, and grants without a matching response type
/// are removed rather than left as an inconsistent pair.
fn reconcile_grant_types(
  response_types : Array[String],
  grant_types : Array[String],
) -> Array[String] {
  let parts : Array[String] = []
  for value in response_types {
    for part in value.split(" ") {
      let part = part.to_owned()
      if !parts.contains(part) {
        parts.push(part)
      }
    }
  }
  let has_code = parts.contains("code")
  let has_implicit = parts.contains("id_token") || parts.contains("token")
  let mut grants = grant_types.copy()
  if has_code && !grants.contains("authorization_code") {
    grants.push("authorization_code")
  }
  if has_implicit && !grants.contains("implicit") {
    grants.push("implicit")
  }
  if !has_implicit && grants.contains("implicit") {
    grants = grants.filter(item => item != "implicit")
  }
  if !has_code && grants.contains("authorization_code") {
    grants = grants.filter(item => item != "authorization_code")
  }
  grants
}

///|
/// Whether a canonical response type carries one component.
fn response_type_requests(response_type : String, component : String) -> Bool {
  response_type.split(" ").collect().any(part => part.to_owned() == component)
}

///|
/// The upstream default `responseTypes`: the code flow, the hybrid code
/// + id_token flow, the implicit id_token flow and `none`. Implicit access
/// tokens are not supported by default (RFC 9700).
pub fn default_response_types() -> Array[String] {
  ["code id_token", "code", "id_token", "none"]
}

///|
/// Supported `response_type` values in canonical form (upstream
/// `configuration.responseTypes`).
pub fn Provider::response_types(self : Provider) -> Array[String] {
  self.response_types.copy()
}

///|
/// The subject identifier types this deployment supports (upstream
/// `configuration.subjectTypes`).
pub fn Provider::subject_types(self : Provider) -> Array[String] {
  self.subject_types.copy()
}

///|
/// The pairwise identifier implementation, when the deployment supplied one.
pub fn Provider::pairwise_identifier(self : Provider) -> PairwiseIdentifier? {
  self.pairwise_identifier
}

///|
/// The `sub` a client sees for an account: unchanged for a public client, and
/// the configured `pairwiseIdentifier(subject, client)` for a pairwise one.
/// Provider validation guarantees a pairwise client has an implementation.
pub fn Provider::subject_identifier(
  self : Provider,
  client : Client,
  subject : String,
) -> String {
  if client.subject_type == "pairwise" {
    match self.pairwise_identifier {
      Some(identifier) => identifier(subject, client)
      // Validation refuses a pairwise client without an implementation; keep
      // the account identifier rather than failing at token issue time.
      None => subject
    }
  } else {
    subject
  }
}

///|
/// Deployment-defined client metadata properties and validator (upstream
/// `configuration.extraClientMetadata`).
pub fn Provider::extra_client_metadata(self : Provider) -> ExtraClientMetadata {
  self.extra_client_metadata
}

///|
/// The token serialization settings this deployment uses (upstream
/// `configuration.formats`).
pub fn Provider::formats(self : Provider) -> Formats {
  self.formats
}

///|
/// The JWA algorithm allow-lists this deployment uses (upstream
/// `configuration.enabledJWA`).
pub fn Provider::enabled_jwa(self : Provider) -> EnabledJwa {
  self.enabled_jwa
}

///|
/// Extra request parameter names recognized by this deployment (upstream
/// `configuration.extraParams`).
pub fn Provider::extra_params(self : Provider) -> Array[String] {
  self.extra_params.copy()
}

///|
/// Default client metadata configured for registration (upstream `clientDefaults`).
pub fn Provider::client_defaults(self : Provider) -> ClientDefaults {
  {
    token_endpoint_auth_method: self.client_defaults.token_endpoint_auth_method,
    response_types: self.client_defaults.response_types.copy(),
    grant_types: self.client_defaults.grant_types.copy(),
    require_signed_request_object: self.client_defaults.require_signed_request_object,
    require_pushed_authorization_requests: self.client_defaults.require_pushed_authorization_requests,
    request_object_encryption_alg: self.client_defaults.request_object_encryption_alg,
    request_object_encryption_enc: self.client_defaults.request_object_encryption_enc,
    dpop_bound_access_tokens: self.client_defaults.dpop_bound_access_tokens,
    tls_client_certificate_bound_access_tokens: self.client_defaults.tls_client_certificate_bound_access_tokens,
  }
}

///|
/// Byte limit for fetching an external document of one purpose (upstream
/// `fetchResponseBodyLimits`); `-1` means unlimited.
pub fn Provider::fetch_response_body_limit(
  self : Provider,
  purpose : String,
) -> Int32 {
  match self.fetch_response_body_limits.get(purpose) {
    Some(limit) => limit
    None => -1
  }
}

///|
/// Additional authorization_details type names accepted by this deployment.
pub fn Provider::rar_types(self : Provider) -> Array[String] {
  self.rar_types.copy()
}

///|
/// Whether a non-OID4VCI authorization detail is accepted by configuration.
pub fn Provider::allows_authorization_detail(
  self : Provider,
  kind : String,
  detail : Json,
) -> Bool {
  guard self.rar_types.contains(kind) else { return false }
  match self.rar_validator {
    Some(validate) => validate(kind, detail)
    None => true
  }
}

///|
/// Maximum accepted clock skew in seconds for JWT timestamp checks.
pub fn Provider::clock_tolerance(self : Provider) -> Int64 {
  self.clock_tolerance
}

///|
/// Whether a browser origin is allowed for a client (upstream `clientBasedCORS`).
pub fn Provider::allows_cors_origin(
  self : Provider,
  origin : String,
  client : Client,
) -> Bool {
  match self.client_based_cors {
    Some(policy) => policy(origin, client)
    None =>
      !origin.is_empty() &&
      origin != "null" &&
      client.redirect_uris.any(uri => origin_of(uri) == origin)
  }
}

///|
/// The scopes this deployment advertises (upstream `configuration.scopes` plus
/// claim-defined scopes).
pub fn Provider::scopes_supported(self : Provider) -> Array[String] {
  let scopes = self.scopes.copy()
  scopes.sort()
  scopes
}

///|
/// The claims a granted scope maps to (upstream `configuration.claims`).
pub fn Provider::claims_for_scope(
  self : Provider,
  scope : String,
) -> Array[String] {
  match self.claims.get(scope) {
    Some(names) => names.copy()
    None => []
  }
}

///|
/// Claims available without a scope, from null entries in `claims`.
pub fn Provider::global_claims(self : Provider) -> Array[String] {
  self.global_claims.copy()
}

///|
/// Claims this deployment may supply, for discovery `claims_supported`.
pub fn Provider::claims_supported(self : Provider) -> Array[String] {
  let claims : Array[String] = []
  for scope in self.scopes {
    if self.claims.get(scope) is Some(names) {
      for name in names {
        if !claims.contains(name) {
          claims.push(name)
        }
      }
    }
  }
  for name in self.global_claims {
    if !claims.contains(name) {
      claims.push(name)
    }
  }
  claims
}

///|
/// The next attestation challenge to advertise, when the feature is enabled.
pub fn Provider::attest_challenge_next(self : Provider, now : Int64) -> String? {
  match self.attest_challenge {
    Some(challenge) => Some(challenge.next_challenge(now))
    None => None
  }
}

///|
/// Whether a challenge presented in a Client Attestation PoP JWT is in the
/// accepted time window.
pub fn Provider::check_attest_challenge(
  self : Provider,
  challenge : String,
  now : Int64,
) -> Bool {
  match self.attest_challenge {
    Some(generator) => generator.check_challenge(challenge, now)
    None => false
  }
}
