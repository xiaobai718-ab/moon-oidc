///|
/// Per-purpose JWA algorithm allow-lists (upstream `configuration.enabledJWA`).
/// Only algorithms this build actually implements can be named; the
/// discovery document and client registration validation both read these lists.
pub struct EnabledJwa {
  priv client_auth_signing : Array[String]
  priv id_token_signing : Array[String]
  priv request_object_signing : Array[String]
  priv userinfo_signing : Array[String]
  priv introspection_signing : Array[String]
  priv authorization_signing : Array[String]
  priv id_token_encryption_alg : Array[String]
  priv id_token_encryption_enc : Array[String]
  priv userinfo_encryption_alg : Array[String]
  priv userinfo_encryption_enc : Array[String]
  priv introspection_encryption_alg : Array[String]
  priv introspection_encryption_enc : Array[String]
  priv request_object_encryption_alg : Array[String]
  priv request_object_encryption_enc : Array[String]
  priv dpop_signing : Array[String]
  priv attest_signing : Array[String]
}

///|
fn jwa_supported_client_auth_signing() -> Array[String] {
  jose_signing_algorithms()
}

///|
fn jwa_supported_id_token_signing() -> Array[String] {
  jose_signing_algorithms()
}

///|
fn jwa_supported_request_object_signing() -> Array[String] {
  jose_signing_algorithms()
}

///|
fn jwa_supported_signing_rs256() -> Array[String] {
  jose_signing_algorithms()
}

///|
fn jwa_supported_rsa_encryption_alg() -> Array[String] {
  supported_jwe_key_algorithms()
}

///|
fn jwa_supported_encryption_enc() -> Array[String] {
  [
    "A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
  ]
}

///|
fn jwa_supported_request_object_encryption_alg() -> Array[String] {
  supported_jwe_key_algorithms()
}

///|
fn jwa_supported_dpop_signing() -> Array[String] {
  jose_signing_algorithms().filter(alg => !alg.has_prefix("HS"))
}

///|
fn jwa_supported_attest_signing() -> Array[String] {
  jose_signing_algorithms().filter(alg => !alg.has_prefix("HS"))
}

///|
fn validate_jwa_list(
  name : String,
  values : Array[String],
  supported : Array[String],
) -> Result[Array[String], String] {
  for value in values {
    guard supported.contains(value) else {
      return Err("unsupported enabledJWA.\{name} algorithm provided")
    }
  }
  Ok(values.copy())
}

///|
pub fn EnabledJwa::default() -> EnabledJwa {
  {
    client_auth_signing: [
      "HS256", "RS256", "PS256", "ES256", "Ed25519", "EdDSA",
    ],
    id_token_signing: ["RS256", "PS256", "ES256", "Ed25519", "EdDSA"],
    request_object_signing: [
      "HS256", "RS256", "PS256", "ES256", "Ed25519", "EdDSA",
    ],
    userinfo_signing: ["RS256", "PS256", "ES256", "Ed25519", "EdDSA"],
    introspection_signing: ["RS256", "PS256", "ES256", "Ed25519", "EdDSA"],
    authorization_signing: ["RS256", "PS256", "ES256", "Ed25519", "EdDSA"],
    id_token_encryption_alg: [
      "A128KW", "A256KW", "ECDH-ES", "RSA-OAEP", "RSA-OAEP-256", "dir",
    ],
    id_token_encryption_enc: [
      "A128CBC-HS256", "A128GCM", "A256CBC-HS512", "A256GCM",
    ],
    userinfo_encryption_alg: [
      "A128KW", "A256KW", "ECDH-ES", "RSA-OAEP", "RSA-OAEP-256", "dir",
    ],
    userinfo_encryption_enc: [
      "A128CBC-HS256", "A128GCM", "A256CBC-HS512", "A256GCM",
    ],
    introspection_encryption_alg: [
      "A128KW", "A256KW", "ECDH-ES", "RSA-OAEP", "RSA-OAEP-256", "dir",
    ],
    introspection_encryption_enc: [
      "A128CBC-HS256", "A128GCM", "A256CBC-HS512", "A256GCM",
    ],
    request_object_encryption_alg: [
      "A128KW", "A256KW", "ECDH-ES", "RSA-OAEP", "RSA-OAEP-256", "dir",
    ],
    request_object_encryption_enc: [
      "A128CBC-HS256", "A128GCM", "A256CBC-HS512", "A256GCM",
    ],
    dpop_signing: ["ES256", "Ed25519", "EdDSA"],
    attest_signing: ["ES256", "Ed25519", "EdDSA"],
  }
}

///|
pub fn EnabledJwa::new(
  client_auth_signing~ : Array[String]? = None,
  id_token_signing~ : Array[String]? = None,
  request_object_signing~ : Array[String]? = None,
  userinfo_signing~ : Array[String]? = None,
  introspection_signing~ : Array[String]? = None,
  authorization_signing~ : Array[String]? = None,
  id_token_encryption_alg~ : Array[String]? = None,
  id_token_encryption_enc~ : Array[String]? = None,
  userinfo_encryption_alg~ : Array[String]? = None,
  userinfo_encryption_enc~ : Array[String]? = None,
  introspection_encryption_alg~ : Array[String]? = None,
  introspection_encryption_enc~ : Array[String]? = None,
  request_object_encryption_alg~ : Array[String]? = None,
  request_object_encryption_enc~ : Array[String]? = None,
  dpop_signing~ : Array[String]? = None,
  attest_signing~ : Array[String]? = None,
) -> Result[EnabledJwa, String] {
  let base = EnabledJwa::default()
  let client_auth_signing = match
    validate_jwa_list(
      "clientAuthSigningAlgValues",
      client_auth_signing.unwrap_or(base.client_auth_signing),
      jwa_supported_client_auth_signing(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let id_token_signing = match
    validate_jwa_list(
      "idTokenSigningAlgValues",
      id_token_signing.unwrap_or(base.id_token_signing),
      jwa_supported_id_token_signing(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let request_object_signing = match
    validate_jwa_list(
      "requestObjectSigningAlgValues",
      request_object_signing.unwrap_or(base.request_object_signing),
      jwa_supported_request_object_signing(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let userinfo_signing = match
    validate_jwa_list(
      "userinfoSigningAlgValues",
      userinfo_signing.unwrap_or(base.userinfo_signing),
      jwa_supported_signing_rs256(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let introspection_signing = match
    validate_jwa_list(
      "introspectionSigningAlgValues",
      introspection_signing.unwrap_or(base.introspection_signing),
      jwa_supported_signing_rs256(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let authorization_signing = match
    validate_jwa_list(
      "authorizationSigningAlgValues",
      authorization_signing.unwrap_or(base.authorization_signing),
      jwa_supported_signing_rs256(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let id_token_encryption_alg = match
    validate_jwa_list(
      "idTokenEncryptionAlgValues",
      id_token_encryption_alg.unwrap_or(base.id_token_encryption_alg),
      jwa_supported_rsa_encryption_alg(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let id_token_encryption_enc = match
    validate_jwa_list(
      "idTokenEncryptionEncValues",
      id_token_encryption_enc.unwrap_or(base.id_token_encryption_enc),
      jwa_supported_encryption_enc(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let userinfo_encryption_alg = match
    validate_jwa_list(
      "userinfoEncryptionAlgValues",
      userinfo_encryption_alg.unwrap_or(base.userinfo_encryption_alg),
      jwa_supported_rsa_encryption_alg(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let userinfo_encryption_enc = match
    validate_jwa_list(
      "userinfoEncryptionEncValues",
      userinfo_encryption_enc.unwrap_or(base.userinfo_encryption_enc),
      jwa_supported_encryption_enc(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let introspection_encryption_alg = match
    validate_jwa_list(
      "introspectionEncryptionAlgValues",
      introspection_encryption_alg.unwrap_or(base.introspection_encryption_alg),
      jwa_supported_rsa_encryption_alg(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let introspection_encryption_enc = match
    validate_jwa_list(
      "introspectionEncryptionEncValues",
      introspection_encryption_enc.unwrap_or(base.introspection_encryption_enc),
      jwa_supported_encryption_enc(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let request_object_encryption_alg = match
    validate_jwa_list(
      "requestObjectEncryptionAlgValues",
      request_object_encryption_alg.unwrap_or(
        base.request_object_encryption_alg,
      ),
      jwa_supported_request_object_encryption_alg(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let request_object_encryption_enc = match
    validate_jwa_list(
      "requestObjectEncryptionEncValues",
      request_object_encryption_enc.unwrap_or(
        base.request_object_encryption_enc,
      ),
      jwa_supported_encryption_enc(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let dpop_signing = match
    validate_jwa_list(
      "dPoPSigningAlgValues",
      dpop_signing.unwrap_or(base.dpop_signing),
      jwa_supported_dpop_signing(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  let attest_signing = match
    validate_jwa_list(
      "attestSigningAlgValues",
      attest_signing.unwrap_or(base.attest_signing),
      jwa_supported_attest_signing(),
    ) {
    Ok(values) => values
    Err(reason) => return Err(reason)
  }
  Ok({
    client_auth_signing,
    id_token_signing,
    request_object_signing,
    userinfo_signing,
    introspection_signing,
    authorization_signing,
    id_token_encryption_alg,
    id_token_encryption_enc,
    userinfo_encryption_alg,
    userinfo_encryption_enc,
    introspection_encryption_alg,
    introspection_encryption_enc,
    request_object_encryption_alg,
    request_object_encryption_enc,
    dpop_signing,
    attest_signing,
  })
}

///|
pub fn EnabledJwa::client_auth_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.client_auth_signing.copy()
}

///|
pub fn EnabledJwa::id_token_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.id_token_signing.copy()
}

///|
pub fn EnabledJwa::request_object_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.request_object_signing.copy()
}

///|
pub fn EnabledJwa::userinfo_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.userinfo_signing.copy()
}

///|
pub fn EnabledJwa::introspection_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.introspection_signing.copy()
}

///|
pub fn EnabledJwa::authorization_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.authorization_signing.copy()
}

///|
pub fn EnabledJwa::id_token_encryption_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.id_token_encryption_alg.copy()
}

///|
pub fn EnabledJwa::id_token_encryption_enc_values(
  self : EnabledJwa,
) -> Array[String] {
  self.id_token_encryption_enc.copy()
}

///|
pub fn EnabledJwa::userinfo_encryption_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.userinfo_encryption_alg.copy()
}

///|
pub fn EnabledJwa::userinfo_encryption_enc_values(
  self : EnabledJwa,
) -> Array[String] {
  self.userinfo_encryption_enc.copy()
}

///|
pub fn EnabledJwa::introspection_encryption_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.introspection_encryption_alg.copy()
}

///|
pub fn EnabledJwa::introspection_encryption_enc_values(
  self : EnabledJwa,
) -> Array[String] {
  self.introspection_encryption_enc.copy()
}

///|
pub fn EnabledJwa::request_object_encryption_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.request_object_encryption_alg.copy()
}

///|
pub fn EnabledJwa::request_object_encryption_enc_values(
  self : EnabledJwa,
) -> Array[String] {
  self.request_object_encryption_enc.copy()
}

///|
pub fn EnabledJwa::dpop_signing_alg_values(self : EnabledJwa) -> Array[String] {
  self.dpop_signing.copy()
}

///|
pub fn EnabledJwa::attest_signing_alg_values(
  self : EnabledJwa,
) -> Array[String] {
  self.attest_signing.copy()
}
