///|
/// Upstream Client.needsSecret: a secret may be required for JOSE even when
/// client authentication itself uses a public key, certificate, or no secret.
pub fn client_metadata_needs_secret(
  metadata : Json,
  auth_method : String,
) -> Bool {
  if ![
      "private_key_jwt", "none", "tls_client_auth", "self_signed_tls_client_auth",
      "attest_jwt_client_auth", "attest_jwt_client_auth_dpop",
    ].contains(auth_method) {
    return true
  }
  guard metadata is Object(fields) else { return false }
  for
    name in [
      "id_token_signed_response_alg", "request_object_signing_alg", "token_endpoint_auth_signing_alg",
      "userinfo_signed_response_alg", "introspection_signed_response_alg", "authorization_signed_response_alg",
    ] {
    if fields.get(name) is Some(String(alg)) && alg.has_prefix("HS") {
      return true
    }
  }
  for
    name in [
      "id_token_encrypted_response_alg", "request_object_encryption_alg", "userinfo_encrypted_response_alg",
      "introspection_encrypted_response_alg", "authorization_encrypted_response_alg",
    ] {
    if fields.get(name) is Some(String(alg)) && symmetric_jwe(alg) {
      return true
    }
  }
  false
}
