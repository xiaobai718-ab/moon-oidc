///|
/// S25: registration metadata that names helper documents (RFC 7591 §2). The
/// engine never reaches the network: the host fetches, the parser only reads the
/// bytes it is handed. A registration that names a document the host did not
/// deliver is refused rather than registered without its keys.

///|
/// A registration body that names its keys by URL.
fn jwks_uri_registration() -> Json {
  {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "private_key_jwt",
    "scope": "openid profile",
    "jwks_uri": "https://client.example/jwks.json",
  }
}

///|
/// A registration body that groups its redirect URIs under a sector identifier.
fn sector_registration() -> Json {
  {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "sector_identifier_uri": "https://client.example/sector.json",
  }
}

///|
test "the host is told which registration documents to read" {
  let targets = registration_fetch_targets(jwks_uri_registration())
  assert_eq(targets, ["https://client.example/jwks.json"])
  assert_eq(registration_fetch_targets(sector_registration()), [
    "https://client.example/sector.json",
  ])
  // Nothing is fetched for a plain registration, and a non-https URL is not a
  // fetch target at all.
  assert_eq(registration_fetch_targets({ "redirect_uris": [] }), [])
  assert_eq(
    registration_fetch_targets({ "jwks_uri": "http://client.example/jwks.json" }),
    [],
  )
}

///|
test "a fetched jwks_uri becomes the client's keys" {
  let key = generate_key("uri-key", 1000L)
  let keys_document : Json = {
    "keys": [{ "kty": "RSA", "kid": key.kid, "n": key.n, "e": key.e }],
  }
  let document = keys_document.stringify()
  let documents : Map[String, String] = {
    "https://client.example/jwks.json": document,
  }
  let registration = parse_client_registration(
    jwks_uri_registration(),
    "uri-client",
    None,
    None,
    documents~,
  ).unwrap()
  assert_eq(registration.client.jwks.length(), 1)
  assert_eq(registration.client.jwks[0].kid, key.kid)
  // A client that registers keys by URL cannot authenticate with
  // private_key_jwt unless those keys arrived.
  let empty_keys : Map[String, String] = {
    "https://client.example/jwks.json": "{\"keys\": []}",
  }
  let not_json : Map[String, String] = {
    "https://client.example/jwks.json": "not json",
  }
  assert_true(
    parse_client_registration(jwks_uri_registration(), "uri-client", None, None)
    is Err(_),
  )
  assert_true(
    parse_client_registration(
      jwks_uri_registration(),
      "uri-client",
      None,
      None,
      documents=empty_keys,
    )
    is Err(_),
  )
  assert_true(
    parse_client_registration(
      jwks_uri_registration(),
      "uri-client",
      None,
      None,
      documents=not_json,
    )
    is Err(_),
  )
  // Inline keys and a URL are mutually exclusive.
  let both : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "private_key_jwt",
    "scope": "openid",
    "jwks": [{ "kty": "RSA", "kid": key.kid, "n": key.n, "e": key.e }],
    "jwks_uri": "https://client.example/jwks.json",
  }
  assert_true(
    parse_client_registration(both, "uri-client", None, None, documents~)
    is Err(_),
  )
}

///|
test "a sector identifier must list every redirect_uri" {
  let documents : Map[String, String] = {
    "https://client.example/sector.json": "[\"http://127.0.0.1:8080/callback\"]",
  }
  let registration = parse_client_registration(
    sector_registration(),
    "sector-client",
    None,
    None,
    documents~,
  ).unwrap()
  assert_eq(registration.client.redirect_uris, [
    "http://127.0.0.1:8080/callback",
  ])
  // A redirect the sector document does not list is refused.
  let other : Map[String, String] = {
    "https://client.example/sector.json": "[\"https://app.example/cb\"]",
  }
  assert_true(
    parse_client_registration(
      sector_registration(),
      "sector-client",
      None,
      None,
      documents=other,
    )
    is Err(_),
  )
  // So is a document that is not a list of URIs, or never arrived.
  assert_true(
    parse_client_registration(
      sector_registration(),
      "sector-client",
      None,
      None,
      documents={ "https://client.example/sector.json": "{\"uris\": []}" },
    )
    is Err(_),
  )
  assert_true(
    parse_client_registration(
      sector_registration(),
      "sector-client",
      None,
      None,
    )
    is Err(_),
  )
}

///|
test "a plain http helper URL is refused" {
  let plain : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "jwks_uri": "http://client.example/jwks.json",
  }
  assert_true(
    parse_client_registration(plain, "plain-client", None, None) is Err(_),
  )
}
