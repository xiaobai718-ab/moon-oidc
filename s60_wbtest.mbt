///|
/// S60: OAuth 2.0 Attestation-Based Client Authentication, the challenge
/// generator, and OAuth Client ID Metadata Document validation.

///|
fn s60_jwk_json(jwk : Jwk) -> Json {
  {
    "kty": Json::string("RSA"),
    "n": Json::string(jwk.n),
    "e": Json::string(jwk.e),
  }
}

///|
fn s60_jwt(
  typ : String,
  kid : String?,
  claims : Json,
  key : @rsa.PrivateKey,
) -> String {
  let header : Map[String, Json] = {
    "alg": Json::string("RS256"),
    "typ": Json::string(typ),
  }
  match kid {
    Some(value) => header["kid"] = Json::string(value)
    None => ()
  }
  dpop_test_jwt(Json::object(header), claims, key)
}

///|
fn s60_attestation_claims(
  subject : String,
  now : Int64,
  instance_jwk : Jwk,
  private_marker~ : Bool = false,
) -> Json {
  let jwk = s60_jwk_json(instance_jwk)
  let cnf : Map[String, Json] = { "jwk": jwk }
  if private_marker {
    match jwk {
      Object(fields) =>
        cnf["jwk"] = Json::object({
          "kty": fields.get("kty").unwrap_or(Json::null()),
          "n": fields.get("n").unwrap_or(Json::null()),
          "e": fields.get("e").unwrap_or(Json::null()),
          "d": Json::string("private"),
        })
      _ => ()
    }
  }
  {
    "sub": Json::string(subject),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + 300).to_double()),
    "cnf": Json::object(cnf),
  }
}

///|
fn s60_pop_claims(
  issuer : String,
  now : Int64,
  jti : String,
  challenge : String,
) -> Json {
  {
    "aud": Json::string(issuer),
    "jti": Json::string(jti),
    "iat": Json::number(now.to_double()),
    "challenge": Json::string(challenge),
  }
}

///|
fn s60_attestation_client(id : String, auth : String, jwk : Jwk) -> Client {
  {
    ..demo_client(),
    client_id: id,
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile"],
    auth_method: auth,
    jwks: [jwk],
  }
}

///|
test "server challenge is deterministic and bounded by the time window" {
  let secret = @utf8.encode("0123456789abcdef0123456789abcdef")
  let challenge = ServerChallenge::new(secret, "OAuth-Client-Attestation-PoP").unwrap()
  let now = 1000L
  let first = challenge.next_challenge(now)
  assert_eq(first, challenge.next_challenge(now))
  assert_true(challenge.check_challenge(first, now))
  assert_true(challenge.check_challenge(first, now + 120L))
  assert_false(challenge.check_challenge(first, now + 300L))
  assert_false(challenge.check_challenge("not-a-challenge", now))
  let other = ServerChallenge::new(secret, "Other").unwrap()
  assert_false(first == other.next_challenge(now))
  assert_true(ServerChallenge::new(@utf8.encode("short"), "info") is Err(_))
  assert_true(ServerChallenge::new(secret, "") is Err(_))
}

///|
test "attestation client auth verifies the attestation and PoP JWT" {
  let (attester_key, attester_jwk) = test_rsa()
  let (instance_key, instance_jwk) = test_rsa()
  let client = s60_attestation_client(
    "attest-app", client_auth_attest_jwt, attester_jwk,
  )
  let features = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
  ).unwrap()
  let provider = Provider::new(
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
      dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    "https://id.example.com",
    [client],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let now = 1000L
  let challenge = provider.attest_challenge_next(now).unwrap()
  assert_true(provider.check_attest_challenge(challenge, now))
  let att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("attest-app", now, instance_jwk),
    attester_key,
  )
  let pop = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "pop-1", challenge),
    instance_key,
  )
  assert_true(
    provider.authenticate_client(
      "attest-app",
      attestation=Some(att),
      attestation_pop=Some(pop),
      now~,
    )
    is Ok(_),
  )
  // The PoP jti is single use.
  assert_true(
    provider.authenticate_client(
      "attest-app",
      attestation=Some(att),
      attestation_pop=Some(pop),
      now~,
    )
    is Err({ error: "invalid_client", .. }),
  )
  // A missing or stale challenge asks the client to use a fresh challenge.
  let bad_challenge_pop = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "pop-2", "wrong"),
    instance_key,
  )
  assert_true(
    provider.authenticate_client(
      "attest-app",
      attestation=Some(att),
      attestation_pop=Some(bad_challenge_pop),
      now~,
    )
    is Err({ error: "use_attestation_challenge", .. }),
  )
  // Wrong audience and a private cnf.jwk are refused.
  let wrong_aud_pop = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://other.example.com", now, "pop-3", challenge),
    instance_key,
  )
  assert_true(
    provider.authenticate_client(
      "attest-app",
      attestation=Some(att),
      attestation_pop=Some(wrong_aud_pop),
      now~,
    )
    is Err({ error: "invalid_client", .. }),
  )
  let private_att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("attest-app", now, instance_jwk, private_marker=true),
    attester_key,
  )
  let pop4 = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "pop-4", challenge),
    instance_key,
  )
  assert_true(
    provider.authenticate_client(
      "attest-app",
      attestation=Some(private_att),
      attestation_pop=Some(pop4),
      now~,
    )
    is Err({ error: "invalid_client", .. }),
  )
  // Wrong subject is refused.
  let wrong_sub_att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("other-client", now, instance_jwk),
    attester_key,
  )
  let pop5 = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "pop-5", challenge),
    instance_key,
  )
  assert_true(
    provider.authenticate_client(
      "attest-app",
      attestation=Some(wrong_sub_att),
      attestation_pop=Some(pop5),
      now~,
    )
    is Err({ error: "invalid_client", .. }),
  )
}

///|
test "combined DPoP attestation mode binds the DPoP key and nonce" {
  let (attester_key, attester_jwk) = test_rsa()
  let (instance_key, instance_jwk) = test_rsa()
  let client = s60_attestation_client(
    "attest-dpop", client_auth_attest_jwt_dpop, attester_jwk,
  )
  let features = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
  ).unwrap()
  let provider = Provider::new(
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
      dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    "https://id.example.com",
    [client],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let now = 1000L
  let att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("attest-dpop", now, instance_jwk),
    attester_key,
  )
  let dpop_claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(now.to_double()),
    "jti": "combined-1",
    "nonce": "server-nonce",
  }
  let proof = dpop_test_jwt(
    dpop_rsa_header("RS256", instance_key),
    dpop_claims,
    instance_key,
  )
  let jkt = dpop_rsa_thumbprint(instance_key)
  assert_true(
    provider.authenticate_client(
      "attest-dpop",
      attestation=Some(att),
      dpop_jkt=Some(jkt),
      dpop_proof=Some(proof),
      now~,
    )
    is Ok(_),
  )
  // Combined mode always requires a DPoP nonce.
  let no_nonce_claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(now.to_double()),
    "jti": "combined-2",
  }
  let no_nonce_proof = dpop_test_jwt(
    dpop_rsa_header("RS256", instance_key),
    no_nonce_claims,
    instance_key,
  )
  assert_true(
    provider.authenticate_client(
      "attest-dpop",
      attestation=Some(att),
      dpop_jkt=Some(jkt),
      dpop_proof=Some(no_nonce_proof),
      now~,
    )
    is Err({ error: "use_dpop_nonce", .. }),
  )
  // The DPoP key must match the attestation cnf.jwk.
  assert_true(
    provider.authenticate_client(
      "attest-dpop",
      attestation=Some(att),
      dpop_jkt=Some("wrong-jkt"),
      dpop_proof=Some(proof),
      now~,
    )
    is Err({ error: "invalid_client", .. }),
  )
}

///|
test "additionalSecuritySignal validates attestation for regular client auth" {
  let (attester_key, attester_jwk) = test_rsa()
  let (instance_key, instance_jwk) = test_rsa()
  let client = { ..demo_client(), jwks: [attester_jwk], }
  let now = 1000L
  let required = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
    attest_additional_security_signal=Some("required"),
  ).unwrap()
  let required_provider = Provider::new(
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
      dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    "https://id.example.com",
    [client],
    features=required,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    required_provider.authenticate_client("demo-web", now~)
    is Err({ error: "invalid_client_attestation", .. }),
  )
  let challenge = required_provider.attest_challenge_next(now).unwrap()
  let att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("demo-web", now, instance_jwk),
    attester_key,
  )
  let pop = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "signal-1", challenge),
    instance_key,
  )
  assert_true(
    required_provider.authenticate_client(
      "demo-web",
      attestation=Some(att),
      attestation_pop=Some(pop),
      now~,
    )
    is Ok(_),
  )
  let optional = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
    attest_additional_security_signal=Some("optional"),
  ).unwrap()
  let optional_provider = Provider::new(
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
      dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    "https://id.example.com",
    [client],
    features=optional,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(optional_provider.authenticate_client("demo-web", now~) is Ok(_))
  let bad = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "signal-2", "bad"),
    instance_key,
  )
  assert_true(
    optional_provider.authenticate_client(
      "demo-web",
      attestation=Some(att),
      attestation_pop=Some(bad),
      now~,
    )
    is Err({ error: "use_attestation_challenge", .. }),
  )
  // Equal attestation and ordinary credentials are refused unless signal mode is on.
  let plain_features = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
  ).unwrap()
  let plain_provider = Provider::new(
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
      dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    "https://id.example.com",
    [client],
    features=plain_features,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    plain_provider.authenticate_client(
      "demo-web",
      attestation=Some(att),
      attestation_pop=Some(pop),
      now~,
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "attestation and metadata document discovery members follow features" {
  let features = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
    attest_additional_security_signal=Some("optional"),
    client_id_metadata_document=Some(true),
  ).unwrap()
  let provider = Provider::new(
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
      dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    "https://id.example.com",
    [],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.metadata() is Object(fields) else {
    fail("expected metadata object")
  }
  assert_eq(fields["challenge_endpoint"], "https://id.example.com/challenge")
  assert_eq(fields["client_attestation_signing_alg_values_supported"], [
    "RS256", "ES256", "Ed25519", "EdDSA",
  ])
  assert_eq(fields["client_attestation_pop_signing_alg_values_supported"], [
    "RS256", "ES256", "Ed25519", "EdDSA",
  ])
  assert_eq(fields["client_attestation_pop_methods_supported"], [
    "attestation_pop_jwt", "dpop_combined", "none",
  ])
  assert_true(fields["client_id_metadata_document_supported"] is True)
  // Feature configuration is read from the upstream object shape.
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {
    #|   "attestClientAuth": {"enabled": true, "additionalSecuritySignal": "required"},
    #|   "clientIdMetadataDocument": true
    #| },
    #| "clients": [], "users": []}
  let configured = load_config(json, None).unwrap().provider()
  assert_true(configured.features().attest_client_auth())
  assert_eq(
    configured.features().attest_additional_security_signal(),
    "required",
  )
  assert_true(configured.features().client_id_metadata_document())
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "features": {"attestClientAuth": {"enabled": true, "additionalSecuritySignal": "sometimes"}},
    #| "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(InvalidConfig(_)))
  // A configured attestation client needs the feature enabled and a public key.
  let (_, jwk) = test_rsa()
  let attest_client = s60_attestation_client(
    "attest-static", client_auth_attest_jwt, jwk,
  )
  assert_true(
    Provider::new(
      enabled_jwa=EnabledJwa::new(
        attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
        dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
      ).unwrap(),
      "https://id.example.com",
      [attest_client],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("attest-static")),
  )
  let enabled = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
  ).unwrap()
  assert_true(
    Provider::new(
      enabled_jwa=EnabledJwa::new(
        attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
        dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
      ).unwrap(),
      "https://id.example.com",
      [attest_client],
      features=enabled,
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Ok(_),
  )
}

///|
test "client id metadata document URLs follow the draft rules" {
  for
    url in [
      "https://client.example.com/client.json", "https://client.example.com/oauth/client?x=1",
      "https://client.example.com/a/b/c",
    ] {
    assert_true(is_valid_client_id_url(url))
  }
  for
    url in [
      "http://client.example.com/client.json", "https://client.example.com/", "https://client.example.com",
      "https://user@client.example.com/client.json", "https://client.example.com/client.json#fragment",
      "https://client.example.com/../client.json", "https://client.example.com/%2e%2e/client.json",
      "https://client.example.com/./client.json", "https://client.example.com/client\\json",
      "https://client.example.com/client json",
    ] {
    assert_false(is_valid_client_id_url(url))
  }
}

///|
test "client id metadata document validation checks metadata rules" {
  let id = "https://client.example.com/client.json"
  let valid : Json = {
    "client_id": Json::string(id),
    "redirect_uris": [Json::string("https://client.example.com/callback")],
    "token_endpoint_auth_method": Json::string("private_key_jwt"),
    "client_uri": Json::string("https://client.example.com"),
  }
  assert_true(validate_client_id_metadata_document(valid, id) is Ok(_))
  assert_true(
    validate_client_id_metadata_document(Json::array([]), id) is Err(_),
  )
  let mismatch : Json = {
    "client_id": Json::string("https://other.example.com/client.json"),
  }
  assert_true(validate_client_id_metadata_document(mismatch, id) is Err(_))
  let secret_method : Json = {
    "client_id": Json::string(id),
    "token_endpoint_auth_method": Json::string("client_secret_basic"),
  }
  assert_true(validate_client_id_metadata_document(secret_method, id) is Err(_))
  let secret_methods : Json = {
    "client_id": Json::string(id),
    "token_endpoint_auth_methods_supported": [
      Json::string("client_secret_post"),
    ],
  }
  assert_true(
    validate_client_id_metadata_document(secret_methods, id) is Err(_),
  )
  let secret_present : Json = {
    "client_id": Json::string(id),
    "client_secret": Json::string("secret"),
  }
  assert_true(
    validate_client_id_metadata_document(secret_present, id) is Err(_),
  )
  let http_redirect : Json = {
    "client_id": Json::string(id),
    "redirect_uris": [Json::string("http://client.example.com/callback")],
  }
  assert_true(validate_client_id_metadata_document(http_redirect, id) is Err(_))
  let http_uri : Json = {
    "client_id": Json::string(id),
    "logo_uri": Json::string("http://client.example.com/logo.png"),
  }
  assert_true(validate_client_id_metadata_document(http_uri, id) is Err(_))
  let bad_shape : Json = {
    "client_id": Json::string(id),
    "redirect_uris": Json::string("https://client.example.com/callback"),
  }
  assert_true(validate_client_id_metadata_document(bad_shape, id) is Err(_))
}
