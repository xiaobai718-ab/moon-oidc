///|
/// OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03):
/// validation reachable without network I/O. The host performs the fetch and
/// turns the document into a dynamic client.

///|
/// Whether `id` is an acceptable Client Identifier URL: https, no userinfo or
/// fragment, a non-root path without dot segments, and no forbidden raw code
/// points.
pub fn is_valid_client_id_url(id : String) -> Bool {
  guard id.has_prefix("https://") else { return false }
  for c in id.iter() {
    let code = c.to_int()
    guard code > 0x20 && code != 0x5c && code != 0x7f else { return false }
  }
  guard !id.contains("#") else { return false }
  let after_scheme = id[8:].to_owned()
  guard !after_scheme.is_empty() else { return false }
  let mut authority_end = after_scheme.length()
  for i in 0..<after_scheme.length() {
    let ch = after_scheme[i]
    if ch == '/' || ch == '?' || ch == '#' {
      authority_end = i
      break
    }
  }
  let authority = after_scheme[:authority_end].to_owned()
  guard !authority.is_empty() && !authority.contains("@") else { return false }
  // Path component: everything from the first `/` up to `?`.
  let raw_path = match after_scheme.find("/") {
    Some(index) => {
      let tail = after_scheme[index:].to_owned()
      match tail.find("?") {
        Some(end) => tail[:end].to_owned()
        None => tail
      }
    }
    None => "/"
  }
  guard raw_path.length() > 1 else { return false }
  for segment in raw_path.split("/") {
    let normalized = segment.to_lower()
    guard normalized != "." &&
      normalized != ".." &&
      normalized != "%2e" &&
      normalized != "%2e%2e" &&
      normalized != ".%2e" &&
      normalized != "%2e." else {
      return false
    }
  }
  true
}

///|
fn metadata_document_https_uri(value : Json) -> Bool {
  match value {
    String(uri) => uri.has_prefix("https://")
    _ => false
  }
}

///|
/// Validate the shape of a fetched Client ID Metadata Document before it is
/// parsed as client registration metadata.
pub fn validate_client_id_metadata_document(
  json : Json,
  client_id : String,
) -> Result[Map[String, Json], String] {
  let fields = match json {
    Object(fields) => fields
    _ => return Err("client_id metadata document is not a JSON object")
  }
  guard fields.get("client_id") == Some(Json::string(client_id)) else {
    return Err(
      "client_id metadata document client_id does not match the expected value",
    )
  }
  let forbidden = [
    "client_secret_basic", "client_secret_post", "client_secret_jwt",
  ]
  match fields.get("token_endpoint_auth_method") {
    Some(String(auth_method)) =>
      if forbidden.contains(auth_method) {
        return Err(
          "client_id metadata document must not use shared-secret token endpoint authentication methods",
        )
      }
    _ => ()
  }
  match fields.get("token_endpoint_auth_methods_supported") {
    Some(Array(items)) =>
      for item in items {
        if item is String(auth_method) && forbidden.contains(auth_method) {
          return Err(
            "client_id metadata document must not use shared-secret token endpoint authentication methods",
          )
        }
      }
    _ => ()
  }
  guard !fields.contains("client_secret") &&
    !fields.contains("client_secret_expires_at") else {
    return Err(
      "client_id metadata document must not contain client_secret or client_secret_expires_at",
    )
  }
  for name in ["redirect_uris", "post_logout_redirect_uris", "request_uris"] {
    match fields.get(name) {
      Some(Array(items)) =>
        for item in items {
          if !metadata_document_https_uri(item) {
            return Err(
              "client_id metadata document " + name + " must be an https: URL",
            )
          }
        }
      Some(_) =>
        return Err("client_id metadata document " + name + " must be an array")
      None => ()
    }
  }
  for
    name in [
      "client_uri", "logo_uri", "policy_uri", "tos_uri", "jwks_uri", "sector_identifier_uri",
      "backchannel_logout_uri", "client_notification_endpoint",
    ] {
    match fields.get(name) {
      Some(value) =>
        if !metadata_document_https_uri(value) {
          return Err(
            "client_id metadata document " + name + " must be an https: URL",
          )
        }
      None => ()
    }
  }
  Ok(fields)
}
