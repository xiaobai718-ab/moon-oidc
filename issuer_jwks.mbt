///|
/// A signing or encryption key injected by the deployment as the issuer's
/// keystore (upstream `configuration.jwks`). Private material stays in this
/// inventory; only `public_jwk` is ever published.
pub(all) struct IssuerJwk {
  kid : String
  alg : String?
  use_kind : String?
  public_jwk : Json
  private_jwk : Json?
  signing_algs : Array[String]
  encryption_algs : Array[String]
  kty : String
  crv : String?
  external : Bool
  signer : ((String, Bytes) -> Result[Bytes, String])?
}

///|
/// A host-provided external signing key (upstream `ExternalSigningKey`). The
/// public JWK must name its `kid` and carry `use: "sig"`; signing goes through
/// the callback and never through private material in this process.
pub(all) struct ExternalIssuerKey {
  jwk : Json
  sign : (String, Bytes) -> Result[Bytes, String]
}

///|
/// The deployment's controlled issuer key inventory. Signing, verification and
/// request decryption all select from this one set.
pub struct IssuerJwks {
  priv keys : Array[IssuerJwk]
}

///|
pub fn IssuerJwks::keys(self : IssuerJwks) -> Array[IssuerJwk] {
  self.keys.copy()
}

///|
pub fn IssuerJwks::is_empty(self : IssuerJwks) -> Bool {
  self.keys.is_empty()
}

///|
fn issuer_b64(text : String) -> String {
  @base64.encode(@utf8.encode(text), padding=false, url_safe=true)
}

///|
fn issuer_jwk_calculate_kid(jwk : Map[String, Json]) -> String? {
  match canonical_public_jwk(jwk) {
    Some(canonical) => {
      let digest = @sha2.hash(@utf8.encode(canonical), kind=Sha256)
      Some(@base64.encode(digest, padding=false, url_safe=true))
    }
    None => None
  }
}

///|
fn issuer_jwk_signature_algorithms(
  kty : String,
  crv : String?,
  alg : String?,
  usage : String?,
) -> Array[String] {
  match usage {
    Some(value) if value != "sig" => return []
    _ => ()
  }
  let available : Array[String] = match kty {
    "RSA" => ["PS256", "PS384", "PS512", "RS256", "RS384", "RS512"]
    "EC" =>
      match crv {
        Some("P-256") => ["ES256"]
        Some("P-384") => ["ES384"]
        Some("P-521") => ["ES512"]
        _ => []
      }
    "OKP" =>
      match crv {
        Some("Ed25519") => ["EdDSA", "Ed25519"]
        _ => []
      }
    _ => []
  }
  match alg {
    Some(selected) => if available.contains(selected) { [selected] } else { [] }
    None => available
  }
}

///|
fn issuer_jwk_encryption_algorithms(
  kty : String,
  crv : String?,
  alg : String?,
  usage : String?,
) -> Array[String] {
  match usage {
    Some(value) if value != "enc" => return []
    _ => ()
  }
  let available : Array[String] = match kty {
    "RSA" => ["RSA-OAEP", "RSA-OAEP-256"]
    "EC" =>
      match crv {
        Some("P-256") | Some("P-384") | Some("P-521") =>
          ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"]
        _ => []
      }
    _ => []
  }
  match alg {
    Some(selected) => if available.contains(selected) { [selected] } else { [] }
    None => available
  }
}

///|
fn issuer_nonempty_string(fields : Map[String, Json], name : String) -> String? {
  match fields.get(name) {
    Some(String(value)) if !value.is_empty() => Some(value)
    _ => None
  }
}

///|
/// Strictly validate one issuer JWK (upstream initialize_keystore.js) and turn
/// it into an inventory entry. Private material is required unless `external`
/// supplies a signing callback.
fn issuer_jwk_parse(
  json : Json,
  index : Int32,
  kids : Map[String, Bool],
  encryption_enabled~ : Bool,
  external~ : ((String, Bytes) -> Result[Bytes, String])? = None,
) -> Result[IssuerJwk, String] {
  let fields = match json {
    Object(fields) => fields
    _ => return Err("jwks.keys[\{index}] must be a JSON object")
  }
  let kty = match fields.get("kty") {
    Some(String(kty)) if kty == "RSA" || kty == "EC" || kty == "OKP" => kty
    _ =>
      return Err(
        "only RSA, EC, OKP, or AKP keys should be part of jwks configuration (index \{index})",
      )
  }
  guard !fields.contains("key_ops") else {
    return Err("jwks.keys[\{index}].key_ops is not supported")
  }
  if fields.contains("x5c") {
    guard fields.get("x5c") is Some(Array(items)) &&
      !items.is_empty() &&
      items.all(item => item is String(value) && !value.is_empty()) else {
      return Err(
        "jwks.keys[\{index}].x5c configuration must be an array of strings",
      )
    }
  }
  for name in ["crv", "alg", "use", "kid"] {
    if fields.contains(name) {
      guard issuer_nonempty_string(fields, name) is Some(_) else {
        return Err(
          "jwks.keys[\{index}].\{name} configuration must be a non-empty string",
        )
      }
    }
  }
  let crv = issuer_nonempty_string(fields, "crv")
  match kty {
    "RSA" => {
      guard issuer_nonempty_string(fields, "e") is Some(_) &&
        issuer_nonempty_string(fields, "n") is Some(_) else {
        return Err(
          "jwks.keys[\{index}].e configuration must be a non-empty string",
        )
      }
    }
    "EC" => {
      let valid_curve = match crv {
        Some("P-256") | Some("P-384") | Some("P-521") => true
        _ => false
      }
      guard valid_curve &&
        issuer_nonempty_string(fields, "x") is Some(_) &&
        issuer_nonempty_string(fields, "y") is Some(_) else {
        return Err(
          "jwks.keys[\{index}].crv configuration must name P-256, P-384 or P-521 with x and y",
        )
      }
    }
    _ => {
      guard crv == Some("Ed25519") &&
        issuer_nonempty_string(fields, "x") is Some(_) else {
        return Err(
          "jwks.keys[\{index}].crv configuration must be Ed25519 with x for OKP keys",
        )
      }
    }
  }
  if external is None {
    match kty {
      "RSA" =>
        for name in ["d", "p", "q", "dp", "dq", "qi"] {
          guard issuer_nonempty_string(fields, name) is Some(_) else {
            return Err(
              "jwks.keys[\{index}].\{name} configuration must be a non-empty string",
            )
          }
        }
      "EC" | "OKP" => {
        guard issuer_nonempty_string(fields, "d") is Some(_) else {
          return Err(
            "jwks.keys[\{index}].d configuration must be a non-empty string",
          )
        }
      }
      _ => ()
    }
  } else {
    guard fields.get("use") == Some(Json::string("sig")) else {
      return Err("jwks.keys[\{index}] configuration \"use\" must be \"sig\"")
    }
  }
  let kid = match issuer_nonempty_string(fields, "kid") {
    Some(kid) => kid
    None =>
      match issuer_jwk_calculate_kid(fields) {
        Some(kid) => kid
        None => return Err("jwks.keys[\{index}] has no calculable kid")
      }
  }
  guard !kids.contains(kid) else {
    return Err(
      "jwks.keys configuration must not contain duplicate \"kid\" values",
    )
  }
  kids[kid] = true
  let signing_algs = issuer_jwk_signature_algorithms(
    kty,
    crv,
    issuer_nonempty_string(fields, "alg"),
    issuer_nonempty_string(fields, "use"),
  )
  let encryption_algs = if encryption_enabled && external is None {
    issuer_jwk_encryption_algorithms(
      kty,
      crv,
      issuer_nonempty_string(fields, "alg"),
      issuer_nonempty_string(fields, "use"),
    )
  } else {
    []
  }
  let combined : Array[String] = []
  for alg in signing_algs {
    if !combined.contains(alg) {
      combined.push(alg)
    }
  }
  for alg in encryption_algs {
    if !combined.contains(alg) {
      combined.push(alg)
    }
  }
  guard !combined.is_empty() else {
    return Err(
      "jwks.keys[\{index}] is of no use given the other configuration, remove it",
    )
  }
  let configured_alg = issuer_nonempty_string(fields, "alg")
  let effective_alg = if combined.length() == 1 {
    Some(combined[0])
  } else {
    configured_alg
  }
  if external is Some(_) && combined.length() > 1 {
    guard issuer_nonempty_string(fields, "alg") is Some(_) else {
      return Err(
        "jwks.keys[\{index}].alg configuration must be a non-empty string",
      )
    }
  }
  let configured_use = issuer_nonempty_string(fields, "use")
  let effective_use = if configured_use is Some(_) {
    configured_use
  } else if !encryption_algs.is_empty() && signing_algs.is_empty() {
    Some("enc")
  } else if !signing_algs.is_empty() && encryption_algs.is_empty() {
    Some("sig")
  } else {
    None
  }
  let private_fields : Map[String, Json] = Map([])
  for name, value in fields {
    private_fields[name] = value
  }
  private_fields["kid"] = Json::string(kid)
  match effective_alg {
    Some(alg) => private_fields["alg"] = Json::string(alg)
    None => private_fields.remove("alg")
  }
  match effective_use {
    Some(use_value) => private_fields["use"] = Json::string(use_value)
    None => private_fields.remove("use")
  }
  let private_jwk : Json? = if external is Some(_) {
    None
  } else {
    guard JoseKey::new(Json::object(private_fields)) is Ok(_) else {
      return Err("Invalid issuer private JWK at jwks.keys[\{index}]")
    }
    Some(Json::object(private_fields))
  }
  let public_fields : Map[String, Json] = {
    "kty": Json::string(kty),
    "kid": Json::string(kid),
  }
  match effective_use {
    Some(use_value) => public_fields["use"] = Json::string(use_value)
    None => ()
  }
  match effective_alg {
    Some(alg) => public_fields["alg"] = Json::string(alg)
    None => ()
  }
  for name in ["crv", "e", "n", "x", "y", "x5c"] {
    match fields.get(name) {
      Some(value) => public_fields[name] = value
      None => ()
    }
  }
  Ok({
    kid,
    alg: effective_alg,
    use_kind: effective_use,
    public_jwk: Json::object(public_fields),
    private_jwk,
    signing_algs,
    encryption_algs,
    kty,
    crv,
    external: external is Some(_),
    signer: external,
  })
}

///|
/// Build an issuer keystore from the configuration's `jwks` object plus any
/// programmatic external signing keys (upstream `configuration.jwks` +
/// `ExternalSigningKey`). Duplicate kids, missing private fields, unusable keys
/// and unsupported `key_ops` are configuration errors.
pub fn IssuerJwks::from_config(
  jwks : Json?,
  external_keys~ : Array[ExternalIssuerKey] = [],
  encryption_enabled~ : Bool = false,
  external_signing_supported~ : Bool = false,
) -> Result[IssuerJwks, String] {
  let keys : Array[IssuerJwk] = []
  let kids : Map[String, Bool] = Map([])
  match jwks {
    Some(json) => {
      let fields = match json {
        Object(fields) => fields
        _ => return Err("keystore must be a JSON Web Key Set formatted object")
      }
      let items = match fields.get("keys") {
        Some(Array(items)) => items
        _ => return Err("keystore must be a JSON Web Key Set formatted object")
      }
      let mut index = 0
      for item in items {
        match issuer_jwk_parse(item, index, kids, encryption_enabled~) {
          Ok(key) => keys.push(key)
          Err(reason) => return Err(reason)
        }
        index += 1
      }
    }
    None => ()
  }
  if !external_keys.is_empty() {
    guard external_signing_supported else {
      return Err(
        "features.externalSigningSupport must be enabled for ExternalSigningKey support",
      )
    }
    let mut index = keys.length()
    for external in external_keys {
      match
        issuer_jwk_parse(
          external.jwk,
          index,
          kids,
          encryption_enabled~,
          external=Some(external.sign),
        ) {
        Ok(key) => keys.push(key)
        Err(reason) => return Err(reason)
      }
      index += 1
    }
  }
  Ok({ keys, })
}

///|
pub fn IssuerJwks::signing_algorithms(self : IssuerJwks) -> Array[String] {
  let algs : Array[String] = []
  for key in self.keys {
    for alg in key.signing_algs {
      if !algs.contains(alg) {
        algs.push(alg)
      }
    }
  }
  algs
}

///|
pub fn IssuerJwks::encryption_algorithms(self : IssuerJwks) -> Array[String] {
  let algs : Array[String] = []
  for key in self.keys {
    for alg in key.encryption_algs {
      if !algs.contains(alg) {
        algs.push(alg)
      }
    }
  }
  algs
}

///|
/// The public JWKS endpoint view: public members only, private parameters and
/// bookkeeping never included.
pub fn IssuerJwks::public_json(self : IssuerJwks) -> Json {
  { "keys": Json::array(self.keys.map(key => key.public_jwk)) }
}

///|
fn issuer_key_score(key : IssuerJwk) -> Int32 {
  let mut score = 0
  if key.alg is Some(_) {
    score += 1
  }
  if key.use_kind is Some(_) {
    score += 1
  }
  score
}

///|
/// Select a signing key for `alg` (and optional `kid`), honoring use, alg,
/// curve and key_ops (upstream KeyStore selectForSign).
pub fn IssuerJwks::select_for_sign(
  self : IssuerJwks,
  alg : String,
  kid~ : String? = None,
) -> Result[IssuerJwk, String] {
  let mut best : IssuerJwk? = None
  let mut best_score = -1
  for key in self.keys {
    if !key.signing_algs.contains(alg) {
      continue
    }
    if kid is Some(expected) && key.kid != expected {
      continue
    }
    let score = issuer_key_score(key)
    if score > best_score {
      best = Some(key)
      best_score = score
    }
  }
  match best {
    Some(key) => Ok(key)
    None => Err("No issuer signing key supports algorithm " + alg)
  }
}

///|
/// Select a request-object decryption key for the JWE header's alg, kid and
/// ephemeral curve (upstream KeyStore selectForDecrypt).
pub fn IssuerJwks::select_for_decrypt(
  self : IssuerJwks,
  alg : String,
  kid~ : String? = None,
  epk_crv~ : String? = None,
) -> Result[IssuerJwk, String] {
  let mut best : IssuerJwk? = None
  let mut best_score = -1
  for key in self.keys {
    if !key.encryption_algs.contains(alg) {
      continue
    }
    if kid is Some(expected) && key.kid != expected {
      continue
    }
    match epk_crv {
      Some(crv) => if key.kty == "EC" && key.crv != Some(crv) { continue }
      None => ()
    }
    let score = issuer_key_score(key)
    if score > best_score {
      best = Some(key)
      best_score = score
    }
  }
  match best {
    Some(key) => Ok(key)
    None => Err("This deployment holds no matching request decryption key")
  }
}

///|
/// Sign a JWT with the selected issuer key. A signing failure is returned to
/// the caller; there is no algorithm substitution or unsigned fallback.
pub fn IssuerJwks::sign_jwt(
  self : IssuerJwks,
  claims : Json,
  alg : String,
  typ~ : String? = None,
  kid~ : String? = None,
) -> Result[String, String] {
  guard claims is Object(_) else { return Err("JWT claims must be an object") }
  let selected = match self.select_for_sign(alg, kid~) {
    Ok(key) => key
    Err(reason) => return Err(reason)
  }
  match selected.signer {
    Some(sign) => {
      let header : Map[String, Json] = {
        "alg": Json::string(alg),
        "kid": Json::string(selected.kid),
      }
      match typ {
        Some(typ) => header["typ"] = Json::string(typ)
        None => ()
      }
      let input = issuer_b64(Json::object(header).stringify()) +
        "." +
        issuer_b64(claims.stringify())
      let signature = match sign(alg, @utf8.encode(input)) {
        Ok(signature) => signature
        Err(reason) => return Err(reason)
      }
      Ok(input + "." + @base64.encode(signature, padding=false, url_safe=true))
    }
    None =>
      match selected.private_jwk {
        Some(private_jwk) =>
          match JoseKey::new(private_jwk) {
            Ok(key) => key.sign(claims, alg, typ~)
            Err(reason) => Err(reason)
          }
        None => Err("No issuer signing key supports algorithm " + alg)
      }
  }
}

///|
/// Open an encrypted request object with the same issuer key inventory used for
/// signing (upstream keystore.selectForDecrypt).
pub fn IssuerJwks::decrypt_request_object(
  self : IssuerJwks,
  value : String,
) -> Result[String, String] {
  let parts = value.split(".").collect()
  guard parts.length() == 5 else {
    return Err("an encrypted request object has five parts")
  }
  let header = match jwt_part_json(parts[0]) {
    Some(header) => header
    None => return Err("the request object header is not JSON")
  }
  if header is Object(fields) &&
    (fields.contains("zip") || fields.contains("crit")) {
    return Err(
      "Compressed or critical-header request objects are not supported",
    )
  }
  let alg = match header {
    { "alg": String(alg), .. } => alg
    _ => return Err("the request object names no key algorithm")
  }
  let enc_name = match header {
    { "enc": String(enc), .. } => enc
    _ => return Err("the request object names no content encryption")
  }
  let kid = match header {
    { "kid": String(kid), .. } => Some(kid)
    _ => None
  }
  let epk_crv = match header {
    { "epk": { "crv": String(crv), .. }, .. } => Some(crv)
    _ => None
  }
  let selected = match self.select_for_decrypt(alg, kid~, epk_crv~) {
    Ok(key) => key
    Err(reason) => return Err(reason)
  }
  let private_json = match selected.private_jwk {
    Some(private_jwk) => private_jwk
    None => return Err("the selected key cannot decrypt")
  }
  let jwk = @jwk.Jwk::read(private_json) catch {
    _ => return Err("the selected key is unreadable")
  }
  let identity = match jwk.material() {
    Rsa(modulus~, exponent~, secret=Some(secret)) if alg.has_prefix("RSA-") => {
      let private = @rsa.PrivateKey::new(modulus, exponent, secret) catch {
        _ => return Err("the selected RSA key is unreadable")
      }
      @jwe.Identity::Rsa(private)
    }
    Ec(curve~, secret=Some(secret), ..) if alg.has_prefix("ECDH-ES") => {
      let selected_curve = match curve {
        "P-256" => @curve.P256
        "P-384" => @curve.P384
        "P-521" => @curve.P521
        _ => return Err("the selected EC key uses an unsupported curve")
      }
      @jwe.Identity::Agreement(selected_curve, secret)
    }
    _ => return Err("the selected key cannot decrypt this request object")
  }
  let algorithm = @jwe.Alg::of(alg) catch {
    _ => return Err("the request object uses an unsupported key algorithm")
  }
  let enc = @jwe.Enc::of(enc_name) catch {
    _ => return Err("the request object uses an unsupported content encryption")
  }
  let plain = @jwe.decrypt(value, key=identity, alg=algorithm, enc~) catch {
    _ => return Err("the request object cannot be opened")
  }
  let text = @utf8.decode(plain) catch {
    _ => return Err("the request object is not UTF-8")
  }
  Ok(text)
}

///|
/// The issuer key inventory configured on this provider, if any.
pub fn Provider::issuer_jwks(self : Provider) -> IssuerJwks? {
  self.issuer_jwks
}

///|
/// Extend the provider's effective algorithm allow-lists with the capabilities
/// of the configured issuer keys (upstream initialize_keystore.js). A key's
/// algorithms only become effective when the deployment's enabledJWA allows
/// them; they are also constrained by the feature switches.
fn IssuerJwks::augment_enabled_jwa(
  self : IssuerJwks,
  base : EnabledJwa,
  encryption_enabled~ : Bool,
) -> Result[EnabledJwa, String] {
  let merge = fn(a : Array[String], b : Array[String]) -> Array[String] {
    let result = a.copy()
    for value in b {
      if !result.contains(value) {
        result.push(value)
      }
    }
    result
  }
  let signing = self.signing_algorithms()
  let encryption = if encryption_enabled {
    self.encryption_algorithms()
  } else {
    []
  }
  EnabledJwa::new(
    client_auth_signing=Some(base.client_auth_signing_alg_values()),
    id_token_signing=Some(merge(base.id_token_signing_alg_values(), signing)),
    request_object_signing=Some(base.request_object_signing_alg_values()),
    userinfo_signing=Some(merge(base.userinfo_signing_alg_values(), signing)),
    introspection_signing=Some(
      merge(base.introspection_signing_alg_values(), signing),
    ),
    authorization_signing=Some(
      merge(base.authorization_signing_alg_values(), signing),
    ),
    id_token_encryption_alg=Some(base.id_token_encryption_alg_values()),
    id_token_encryption_enc=Some(base.id_token_encryption_enc_values()),
    userinfo_encryption_alg=Some(base.userinfo_encryption_alg_values()),
    userinfo_encryption_enc=Some(base.userinfo_encryption_enc_values()),
    introspection_encryption_alg=Some(
      base.introspection_encryption_alg_values(),
    ),
    introspection_encryption_enc=Some(
      base.introspection_encryption_enc_values(),
    ),
    request_object_encryption_alg=Some(
      merge(base.request_object_encryption_alg_values(), encryption),
    ),
    request_object_encryption_enc=Some(
      base.request_object_encryption_enc_values(),
    ),
    dpop_signing=Some(base.dpop_signing_alg_values()),
    attest_signing=Some(base.attest_signing_alg_values()),
  )
}
