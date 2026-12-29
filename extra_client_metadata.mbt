///|
/// Where client metadata came from. Upstream hands the request context to
/// `extraClientMetadata.validator` for registration and update requests and
/// `undefined` for every other client construction path.
pub(all) enum ClientMetadataSource {
  /// A client supplied in configuration or code (upstream `ctx === undefined`).
  Configured
  /// An RFC 7591 client registration request.
  Registration
  /// An RFC 7592 client update request.
  Update
}

///|
/// Upstream `extraClientMetadata.validator(ctx, key, value, metadata)`.
///
/// It runs once for every property listed in `ExtraClientMetadata.properties`,
/// whether or not the client sent it. `metadata` holds the client metadata this
/// implementation models plus the listed properties; a change made to it (for
/// example assigning a default for the listed property) is kept, and returning
/// `Err(reason)` refuses the client — `invalid_client_metadata` on a
/// registration request, a configuration error for a static client.
pub type ClientMetadataValidator = (
  ClientMetadataSource,
  String,
  Json?,
  Map[String, Json],
) -> Result[Unit, String]

///|
/// Upstream `configuration.extraClientMetadata`: deployment-defined client
/// metadata properties that registration and configuration may carry next to the
/// standard ones, and the validator that checks them.
///
/// Standard metadata stays typed on `Client`; the listed properties live in
/// `Client::extra_metadata` verbatim, are echoed by registration responses, and
/// survive the store round trip.
pub(all) struct ExtraClientMetadata {
  properties : Array[String]
  validator : ClientMetadataValidator?
}

///|
pub fn ExtraClientMetadata::default() -> ExtraClientMetadata {
  { properties: [], validator: None, }
}

///|
/// Build a policy table; every listed property must be a non-empty name.
pub fn ExtraClientMetadata::new(
  properties~ : Array[String] = [],
  validator~ : ClientMetadataValidator? = None,
) -> Result[ExtraClientMetadata, String] {
  guard properties.all(property => !property.is_empty()) else {
    return Err("extraClientMetadata.properties must be non-empty strings")
  }
  Ok({ properties: properties.copy(), validator, })
}

///|
/// The client metadata names this implementation models, as they are named in an
/// RFC 7591 registration request. Everything else is dropped unless the
/// deployment lists it in `ExtraClientMetadata.properties`, as upstream's
/// `ensureStripUnrecognized` does.
fn recognized_client_metadata() -> Array[String] {
  [
    "redirect_uris", "response_types", "grant_types", "token_endpoint_auth_method",
    "scope", "post_logout_redirect_uris", "backchannel_logout_uri", "client_notification_endpoint",
    "jwks", "jwks_uri", "sector_identifier_uri", "subject_type", "tls_client_auth_subject",
    "tls_client_auth_subject_dn", "tls_client_auth_san_dns", "tls_client_auth_san_email",
    "tls_client_auth_san_ip", "tls_client_auth_san_uri", "application_type", "response_modes",
    "default_max_age", "client_name", "id_token_encrypted_response_alg", "id_token_encrypted_response_enc",
    "introspection_signed_response_alg", "introspection_encrypted_response_alg",
    "introspection_encrypted_response_enc", "userinfo_signed_response_alg", "userinfo_encrypted_response_alg",
    "userinfo_encrypted_response_enc", "authorization_signed_response_alg", "authorization_encrypted_response_alg",
    "authorization_encrypted_response_enc", "request_object_signing_alg", "default_acr_values",
    "require_auth_time", "backchannel_token_delivery_mode", "backchannel_client_notification_endpoint",
    "backchannel_user_code_parameter", "backchannel_authentication_request_signing_alg",
    "id_token_signed_response_alg", "token_endpoint_auth_signing_alg",
  ]
}

///|
/// Run the extraClientMetadata policy over one client's metadata: keep the
/// recognised names and the listed properties, call the validator once per
/// listed property, and return the metadata to keep reading plus the listed
/// properties as they ended up. `metadata` itself is not modified.
fn resolve_extra_client_metadata(
  extra : ExtraClientMetadata,
  source : ClientMetadataSource,
  metadata : Map[String, Json],
  features~ : Features = Features::default(),
  mtls_enabled~ : Bool = false,
  certificate_bound_access_tokens~ : Bool = false,
) -> Result[(Map[String, Json], Map[String, Json]), String] {
  let recognized = recognized_client_metadata()
  // Upstream client_schema.js recognizes these metadata properties only while
  // the feature that gives them meaning is enabled.
  if features.request_objects() {
    recognized.push("require_signed_request_object")
    if features.encryption() {
      recognized.push("request_object_encryption_alg")
      recognized.push("request_object_encryption_enc")
    }
  }
  if features.pushed_authorization_requests() {
    recognized.push("require_pushed_authorization_requests")
  }
  if features.dpop() {
    recognized.push("dpop_bound_access_tokens")
  }
  if mtls_enabled && certificate_bound_access_tokens {
    recognized.push("tls_client_certificate_bound_access_tokens")
  }
  let working : Map[String, Json] = Map([])
  for key, value in metadata {
    if recognized.contains(key) || extra.properties.contains(key) {
      working[key] = value
    }
  }
  if extra.validator is Some(validate) {
    for property in extra.properties {
      match validate(source, property, working.get(property), working) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    }
  }
  let extras : Map[String, Json] = Map([])
  for property in extra.properties {
    if working.get(property) is Some(value) {
      extras[property] = value
    }
  }
  Ok((working, extras))
}

///|
/// A configured client's metadata in the RFC 7591 shape
/// `resolve_extra_client_metadata` expects, so a static client's custom
/// properties go through the same validator a registered client hits.
fn client_metadata_fields(client : Client) -> Map[String, Json] {
  let fields : Map[String, Json] = Map([])
  fields["redirect_uris"] = Json::array(client.redirect_uris.map(Json::string))
  fields["scope"] = Json::string(client.scopes.join(" "))
  fields["token_endpoint_auth_method"] = Json::string(client.auth_method)
  fields["subject_type"] = Json::string(client.subject_type)
  fields["application_type"] = Json::string(client.application_type)
  fields["grant_types"] = Json::array(client.grant_types.map(Json::string))
  if !client.response_modes.is_empty() {
    fields["response_modes"] = Json::array(
      client.response_modes.map(Json::string),
    )
  }
  if client.default_max_age is Some(max_age) {
    fields["default_max_age"] = Json::number(max_age.to_double())
  }
  if client.client_name is Some(name) {
    fields["client_name"] = Json::string(name)
  }
  if client.sector_identifier_uri is Some(uri) {
    fields["sector_identifier_uri"] = Json::string(uri)
  }
  fields["response_types"] = Json::array(
    client.response_types.map(Json::string),
  )
  fields["require_signed_request_object"] = Json::boolean(
    client.require_signed_request_object,
  )
  fields["require_pushed_authorization_requests"] = Json::boolean(
    client.require_pushed_authorization_requests,
  )
  fields["dpop_bound_access_tokens"] = Json::boolean(
    client.dpop_bound_access_tokens,
  )
  fields["tls_client_certificate_bound_access_tokens"] = Json::boolean(
    client.tls_client_certificate_bound_access_tokens,
  )
  if client.request_object_encryption_alg is Some(alg) {
    fields["request_object_encryption_alg"] = Json::string(alg)
  }
  if client.request_object_encryption_enc is Some(enc) {
    fields["request_object_encryption_enc"] = Json::string(enc)
  }
  if !client.jwks.is_empty() {
    fields["jwks"] = Json::array(client.jwks.map(jwk_entry))
  }
  if !client.post_logout_redirect_uris.is_empty() {
    fields["post_logout_redirect_uris"] = Json::array(
      client.post_logout_redirect_uris.map(Json::string),
    )
  }
  if client.tls_client_subject is Some(subject) {
    fields["tls_client_auth_subject"] = Json::string(subject)
  }
  if client.backchannel_logout_uri is Some(uri) {
    fields["backchannel_logout_uri"] = Json::string(uri)
  }
  if client.client_notification_endpoint is Some(uri) {
    fields["client_notification_endpoint"] = Json::string(uri)
  }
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
  for key, value in client.extra_metadata {
    fields[key] = value
  }
  fields
}
