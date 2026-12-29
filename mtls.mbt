///|
/// TLS evidence provided by the HTTP/TLS host, not an OAuth request parameter.
/// `authorized` means the host verified the peer's chain against its trust store.
pub(all) struct MtlsContext {
  certificate_pem : String
  authorized : Bool
  subject_dn : String?
}

///|
pub fn MtlsContext::new(
  certificate_pem : String,
  authorized~ : Bool = false,
  subject_dn~ : String? = None,
) -> MtlsContext {
  { certificate_pem, authorized, subject_dn, }
}

///|
/// Host hooks mirror mTLS.getCertificate/certificateAuthorized/
/// certificateSubjectMatches. Absent hooks use the supplied TLS evidence.
pub struct MtlsOptions {
  priv tls_client_auth : Bool
  priv self_signed_tls_client_auth : Bool
  priv get_certificate : ((MtlsContext) -> String?)?
  priv certificate_authorized : ((MtlsContext) -> Bool)?
  priv subject_matches : ((MtlsContext, String, String) -> Bool)?
}

///|
pub fn MtlsOptions::new(
  tls_client_auth~ : Bool = false,
  self_signed_tls_client_auth~ : Bool = false,
  get_certificate~ : ((MtlsContext) -> String?)? = None,
  certificate_authorized~ : ((MtlsContext) -> Bool)? = None,
  subject_matches~ : ((MtlsContext, String, String) -> Bool)? = None,
) -> MtlsOptions {
  {
    tls_client_auth,
    self_signed_tls_client_auth,
    get_certificate,
    certificate_authorized,
    subject_matches,
  }
}

///|
pub fn certificate_thumbprint(pem : String) -> Result[String, String] {
  let der = @x509.pem(pem) catch {
    _ => return Err("Malformed client certificate")
  }
  let _ = @x509.parse(der) catch {
    _ => return Err("Malformed client certificate")
  }
  Ok(@base64.encode(@sha2.hash(der, kind=Sha256), padding=false, url_safe=true))
}

///|
pub fn Provider::trust_proxy_certificates(self : Provider) -> Bool {
  self.trust_proxy_client_cert
}

///|
pub fn Provider::mtls_options(self : Provider) -> MtlsOptions? {
  self.mtls
}

///|
fn mtls_binding(context : MtlsContext?, fallback : String?) -> String? {
  match context {
    Some(context) =>
      match certificate_thumbprint(context.certificate_pem) {
        Ok(value) => Some(value)
        Err(_) => None
      }
    None => fallback
  }
}

///|
fn MtlsOptions::authenticate(
  self : MtlsOptions,
  client : Client,
  context : MtlsContext?,
) -> Bool {
  let context = match context {
    Some(context) => context
    None => return false
  }
  let certificate = match self.get_certificate {
    Some(get) => get(context)
    None => Some(context.certificate_pem)
  }
  let certificate = match certificate {
    Some(value) => value
    None => return false
  }
  let thumbprint = match certificate_thumbprint(certificate) {
    Ok(value) => value
    Err(_) => return false
  }
  if client.auth_method == "self_signed_tls_client_auth" {
    guard self.self_signed_tls_client_auth else { return false }
    return client
      .jose_public_keys()
      .any(json => {
        guard json is Object(fields) else { return false }
        if fields.get("x5t#S256") == Some(Json::string(thumbprint)) {
          return true
        }
        match fields.get("x5c") {
          Some(Array([String(leaf), ..])) => {
            let raw = @base64.decode(leaf) catch { _ => return false }
            @base64.encode(
              @sha2.hash(raw, kind=Sha256),
              padding=false,
              url_safe=true,
            ) ==
            thumbprint
          }
          _ => false
        }
      })
  }
  guard self.tls_client_auth else { return false }
  let authorized = match self.certificate_authorized {
    Some(check) => check(context)
    None => context.authorized
  }
  guard authorized else { return false }
  let (property, expected) = match client.tls_subject_selector {
    Some(selector) => selector
    None =>
      match client.tls_client_subject {
        Some(value) => ("tls_client_auth_subject_dn", value)
        None => return false
      }
  }
  match self.subject_matches {
    Some(check) => check(context, property, expected)
    None => {
      if property == "tls_client_auth_subject_dn" {
        return context.subject_dn == Some(expected)
      }
      let der = @x509.pem(certificate) catch { _ => return false }
      let cert = @x509.parse(der) catch { _ => return false }
      cert.exts.san.any(name => {
        match name {
          Dns(value) =>
            property == "tls_client_auth_san_dns" && value == expected
          Email(value) =>
            property == "tls_client_auth_san_email" && value == expected
          Uri(value) =>
            property == "tls_client_auth_san_uri" && value == expected
          Ip(value) =>
            property == "tls_client_auth_san_ip" &&
            mtls_ip_bytes(expected) == Some(value)
          _ => false
        }
      })
    }
  }
}

///|
fn mtls_ip_bytes(value : String) -> Bytes? {
  if !value.contains(":") {
    let parts = value.split(".").collect()
    guard parts.length() == 4 else { return None }
    let bytes : Array[Byte] = []
    for part in parts {
      guard !part.is_empty() && part.length() <= 3 else { return None }
      let mut number = 0
      for char in part {
        guard char >= '0' && char <= '9' else { return None }
        number = number * 10 + char.to_int() - '0'.to_int()
      }
      guard number <= 255 else { return None }
      bytes.push(number.to_byte())
    }
    return Some(Bytes::from_array(bytes))
  }
  let compressed = value.split("::").collect()
  guard compressed.length() <= 2 else { return None }
  let groups : Array[Array[Int32]] = []
  for side in compressed {
    let words : Array[Int32] = []
    if !side.is_empty() {
      for word in side.split(":") {
        if word.contains(".") {
          guard mtls_ip_bytes(word.to_owned()) is Some(ip) && ip.length() == 4 else {
            return None
          }
          words.push(ip[0].to_int() * 256 + ip[1].to_int())
          words.push(ip[2].to_int() * 256 + ip[3].to_int())
        } else {
          guard !word.is_empty() && word.length() <= 4 else { return None }
          let mut number = 0
          for char in word.to_lower() {
            let digit = if char >= '0' && char <= '9' {
              char.to_int() - '0'.to_int()
            } else if char >= 'a' && char <= 'f' {
              char.to_int() - 'a'.to_int() + 10
            } else {
              return None
            }
            number = number * 16 + digit
          }
          words.push(number)
        }
      }
    }
    groups.push(words)
  }
  let words = groups[0].copy()
  if groups.length() == 2 {
    let missing = 8 - groups[0].length() - groups[1].length()
    guard missing > 0 else { return None }
    for _ in 0..<missing {
      words.push(0)
    }
    for word in groups[1] {
      words.push(word)
    }
  }
  guard words.length() == 8 else { return None }
  let bytes : Array[Byte] = []
  for word in words {
    bytes.push((word / 256).to_byte())
    bytes.push((word % 256).to_byte())
  }
  Some(Bytes::from_array(bytes))
}

///|
fn client_tls_selector(
  fields : Map[String, Json],
) -> Result[(String, String)?, String] {
  let selectors : Array[(String, String)] = []
  for
    name in [
      "tls_client_auth_subject_dn", "tls_client_auth_san_dns", "tls_client_auth_san_email",
      "tls_client_auth_san_ip", "tls_client_auth_san_uri",
    ] {
    match fields.get(name) {
      None => ()
      Some(String(value)) if !value.is_empty() => selectors.push((name, value))
      _ => return Err(name + " must be a non-empty string")
    }
  }
  if selectors.length() > 1 {
    return Err(
      "Only one TLS client certificate subject value may be registered",
    )
  }
  Ok(if selectors.is_empty() { None } else { Some(selectors[0]) })
}
