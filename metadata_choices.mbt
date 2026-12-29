///|
fn client_metadata_choices() -> Array[(String, String)] {
  [
    (
      "authorization_encrypted_response_alg", "authorization_encryption_alg_values_supported",
    ),
    (
      "authorization_encrypted_response_enc", "authorization_encryption_enc_values_supported",
    ),
    (
      "authorization_signed_response_alg", "authorization_signing_alg_values_supported",
    ),
    (
      "backchannel_authentication_request_signing_alg", "backchannel_authentication_request_signing_alg_values_supported",
    ),
    (
      "id_token_encrypted_response_alg", "id_token_encryption_alg_values_supported",
    ),
    (
      "id_token_encrypted_response_enc", "id_token_encryption_enc_values_supported",
    ),
    ("id_token_signed_response_alg", "id_token_signing_alg_values_supported"),
    (
      "introspection_encrypted_response_alg", "introspection_encryption_alg_values_supported",
    ),
    (
      "introspection_encrypted_response_enc", "introspection_encryption_enc_values_supported",
    ),
    (
      "introspection_signed_response_alg", "introspection_signing_alg_values_supported",
    ),
    (
      "request_object_encryption_alg", "request_object_encryption_alg_values_supported",
    ),
    (
      "request_object_encryption_enc", "request_object_encryption_enc_values_supported",
    ),
    (
      "request_object_signing_alg", "request_object_signing_alg_values_supported",
    ),
    ("subject_type", "subject_types_supported"),
    ("token_endpoint_auth_method", "token_endpoint_auth_methods_supported"),
    (
      "token_endpoint_auth_signing_alg", "token_endpoint_auth_signing_alg_values_supported",
    ),
    (
      "userinfo_encrypted_response_alg", "userinfo_encryption_alg_values_supported",
    ),
    (
      "userinfo_encrypted_response_enc", "userinfo_encryption_enc_values_supported",
    ),
    ("userinfo_signed_response_alg", "userinfo_signing_alg_values_supported"),
  ]
}

///|
/// Resolve rpMetadataChoices before defaulting, secret generation, helper
/// document fetching or ordinary client validation. Explicit preferences win
/// when supported; otherwise use the first supported offered value. Choices
/// are not retained in the registered client's metadata.
pub fn Provider::resolve_client_metadata_choices(
  self : Provider,
  json : Json,
  cimd~ : Bool = false,
) -> Result[Json, String] {
  guard self.features().rp_metadata_choices() || cimd else { return Ok(json) }
  guard json is Object(original) else {
    return Err("client metadata must be an object")
  }
  let fields = original.copy()
  let schema = { ..self, discovery: Map([]), }
  guard schema.metadata() is Object(supported) else {
    return Err("Invalid provider metadata")
  }
  for (target, choice) in client_metadata_choices() {
    if !self.features().rp_metadata_choices() &&
      target != "token_endpoint_auth_method" {
      continue
    }
    let offered = match fields.get(choice) {
      Some(offered) => offered
      None => continue
    }
    fields.remove(choice)
    // Feature-disabled metadata is unrecognized by the upstream schema.
    let allowed = match supported.get(choice) {
      Some(Array(allowed)) => allowed
      _ => continue
    }
    guard offered is Array(offered) else {
      return Err(choice + " must be an array")
    }
    guard offered.all(value => value is String(text) && !text.is_empty()) else {
      return Err(choice + " must only contain non-empty strings")
    }
    let options : Array[Json] = []
    if fields.get(target) is Some(explicit) {
      guard offered.contains(explicit) else {
        return Err(choice + " must include the value of provided " + target)
      }
      options.push(explicit)
    }
    if cimd &&
      target == "token_endpoint_auth_method" &&
      offered.contains(Json::string("private_key_jwt")) {
      options.insert(0, Json::string("private_key_jwt"))
    }
    options.append(offered)
    let mut selected = None
    for option in options {
      if allowed.contains(option) {
        selected = Some(option)
        break
      }
    }
    match selected {
      Some(selected) => fields[target] = selected
      None => return Err(choice + " includes no supported values")
    }
  }
  if cimd && !fields.contains("token_endpoint_auth_method") {
    fields["token_endpoint_auth_method"] = "none"
  }
  Ok(Json::object(fields))
}
