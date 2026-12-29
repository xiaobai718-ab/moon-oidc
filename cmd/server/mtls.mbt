///|
/// A deployment must opt in to trusting its TLS terminator before any forwarded
/// TLS evidence is considered. Header names are a host concern, not OAuth input.
fn mtls_request_context(
  provider : @oidc.Provider,
  headers : Map[@http.CaseInsensitiveString, String],
) -> @oidc.MtlsContext? {
  guard provider.trust_proxy_certificates() else { return None }
  let raw = headers.get("X-Client-Cert")
  let raw = match raw {
    Some(raw) => raw
    None => return None
  }
  let pem = form_decode(raw) catch { _ => return None }
  Some(
    @oidc.MtlsContext::new(
      pem,
      authorized=headers.get("X-Client-Cert-Verify") == Some("SUCCESS"),
      subject_dn=headers.get("X-Client-Cert-Subject"),
    ),
  )
}
