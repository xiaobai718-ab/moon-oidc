///|
/// Copy a JSON object with overrides and optional removals.
fn issuer_json_variant(
  base : Json,
  updates : Map[String, Json],
  remove : Array[String],
) -> Json {
  match base {
    Object(fields) => {
      let copy = fields.copy()
      for key, value in updates {
        copy[key] = value
      }
      for key in remove {
        copy.remove(key)
      }
      Json::object(copy)
    }
    _ => base
  }
}

///|
fn issuer_jwks_json(keys : Array[Json]) -> Json {
  Json::object({ "keys": Json::array(keys) })
}

///|
fn issuer_decode_b64(text : String) -> Bytes raise {
  let sb = StringBuilder()
  sb.write_string(text)
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true)
}

///|
fn issuer_test_engine(
  provider : Provider,
  accounts : AccountStore,
) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts~,
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "issuer-key-id-" + count.val.to_string()
    },
    sign=_ => abort("legacy host signer must not be used"),
  )
}

///|
fn issuer_jwt_header(token : String) -> Json raise {
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { fail("expected a compact JWT") }
  match jwt_part_json(parts[0]) {
    Some(header) => header
    None => fail("malformed JWT header")
  }
}

///|
test "issuer jwks signs with the configured key and publishes only public members" {
  let es256 = generate_signing_jwk("ES256", "key-es256").unwrap()
  let es384 = generate_signing_jwk("ES384", "key-es384").unwrap()
  let config : Json = {
    "issuer": "https://id.example.com",
    "jwks": { "keys": [es256, es384] },
    "features": { "encryption": true },
    "clients": [
      {
        "client_id": "c256",
        "token_endpoint_auth_method": "none",
        "redirect_uris": ["http://127.0.0.1:8080/callback"],
        "scopes": ["openid"],
        "response_types": ["code", "code id_token"],
        "id_token_signed_response_alg": "ES256",
      },
      {
        "client_id": "c384",
        "token_endpoint_auth_method": "none",
        "redirect_uris": ["http://127.0.0.1:8081/callback"],
        "scopes": ["openid"],
        "response_types": ["code", "code id_token"],
        "id_token_signed_response_alg": "ES384",
      },
    ],
    "users": [
      {
        "sub": "issuer-user",
        "username": "alice",
        "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA",
        "name": "Alice",
      },
    ],
  }
  let loaded = match load_config(config.stringify(), None) {
    Ok(value) => value
    Err(error) => fail("load: " + error.message())
  }
  let provider = loaded.provider()
  guard provider.issuer_jwks() is Some(jwks) else {
    fail("expected configured issuer jwks")
  }
  // Both key algorithms were folded into the provider's effective lists.
  let metadata = provider.metadata()
  guard metadata is Object(metadata_fields) else { fail("metadata") }
  guard metadata_fields.get("id_token_signing_alg_values_supported")
    is Some(Array(id_algs)) else {
    fail("missing id token alg list")
  }
  assert_true(id_algs.contains(Json::string("ES256")))
  assert_true(id_algs.contains(Json::string("ES384")))
  // The public JWKS view never carries private parameters.
  let public_jwks = jwks.public_json()
  guard public_jwks is { "keys": Array(public_keys), .. } &&
    public_keys.length() == 2 else {
    fail("expected two published keys")
  }
  for key in public_keys {
    guard key is Object(fields) else { fail("key not object") }
    for private_name in ["d", "p", "q", "dp", "dq", "qi", "oth", "priv"] {
      assert_false(fields.contains(private_name))
    }
    assert_true(fields.contains("kid"))
    assert_true(fields.contains("kty"))
  }
  let engine = issuer_test_engine(provider, loaded.accounts())
  let cases : Array[(String, String, String, Json)] = [
    ("c256", "http://127.0.0.1:8080/callback", "ES256", es256),
    ("c384", "http://127.0.0.1:8081/callback", "ES384", es384),
  ]
  for (client_id, redirect_uri, alg, private_jwk) in cases {
    let request : AuthorizationRequest = {
      ..valid_request(),
      client_id,
      redirect_uri,
      response_type: "code id_token",
      scope: "openid",
      nonce: Some("issuer-nonce"),
    }
    let uid = match engine.begin(request, "browser") {
      Ok(value) => value
      Err(error) => fail("begin: " + error.error_description)
    }
    let response = match
      engine.login(uid, "browser", Some("issuer-user"), consent=true) {
      Ok(value) => value
      Err(error) => fail("login: " + error.error_description)
    }
    let id_token = response.parameter("id_token").unwrap()
    guard issuer_jwt_header(id_token) is Object(header) else { fail("header") }
    assert_eq(header.get("alg"), Some(Json::string(alg)))
    let expected_kid = if alg == "ES256" { "key-es256" } else { "key-es384" }
    assert_eq(header.get("kid"), Some(Json::string(expected_kid)))
    let public_jwk = JoseKey::new(private_jwk).unwrap().public_json()
    let verified = JoseKey::new(public_jwk).unwrap().verify(id_token, [alg])
    assert_true(verified is Ok(_))
    // The other configured key must not verify this signature.
    let other_jwk = if alg == "ES256" { es384 } else { es256 }
    let other_public = JoseKey::new(other_jwk).unwrap().public_json()
    assert_true(
      JoseKey::new(other_public).unwrap().verify(id_token, [alg]) is Err(_),
    )
  }
}

///|
test "issuer jwks validation refuses malformed keys" {
  let valid = generate_signing_jwk("ES256", "valid-kid").unwrap()
  // Missing private material (d) is refused for a configured private key.
  let no_d = issuer_json_variant(valid, Map([]), ["d"])
  assert_true(
    IssuerJwks::from_config(
      Some(issuer_jwks_json([no_d])),
      encryption_enabled=true,
    )
    is Err("jwks.keys[0].d configuration must be a non-empty string"),
  )
  // key_ops is not supported on issuer jwks keys.
  let with_ops = issuer_json_variant(
    valid,
    { "key_ops": Json::array([Json::string("sign")]) },
    [],
  )
  assert_true(
    IssuerJwks::from_config(
      Some(issuer_jwks_json([with_ops])),
      encryption_enabled=true,
    )
    is Err("jwks.keys[0].key_ops is not supported"),
  )
  // Duplicate kids are refused.
  assert_true(
    IssuerJwks::from_config(
      Some(issuer_jwks_json([valid, valid])),
      encryption_enabled=true,
    )
    is Err("jwks.keys configuration must not contain duplicate \"kid\" values"),
  )
  // An algorithm incompatible with the key type makes the key unusable.
  let wrong_alg = issuer_json_variant(valid, { "alg": Json::string("RS256") }, [])
  assert_true(
    IssuerJwks::from_config(
      Some(issuer_jwks_json([wrong_alg])),
      encryption_enabled=true,
    )
    is Err("jwks.keys[0] is of no use given the other configuration, remove it"),
  )
  // use: enc is only useful while the encryption feature is enabled.
  let enc_only = issuer_json_variant(valid, { "use": Json::string("enc") }, [])
  assert_true(
    IssuerJwks::from_config(
      Some(issuer_jwks_json([enc_only])),
      encryption_enabled=false,
    )
    is Err("jwks.keys[0] is of no use given the other configuration, remove it"),
  )
  let enc_jwks = IssuerJwks::from_config(
    Some(issuer_jwks_json([enc_only])),
    encryption_enabled=true,
  ).unwrap()
  assert_true(enc_jwks.signing_algorithms().is_empty())
  assert_true(enc_jwks.encryption_algorithms().contains("ECDH-ES"))
  // A missing kid is calculated from the public components.
  let no_kid = issuer_json_variant(valid, Map([]), ["kid"])
  let calculated = IssuerJwks::from_config(
    Some(issuer_jwks_json([no_kid])),
    encryption_enabled=true,
  ).unwrap()
  let keys = calculated.keys()
  assert_eq(keys.length(), 1)
  assert_true(keys[0].kid.length() > 10)
  assert_true(
    keys[0].public_jwk is Object(public_fields) &&
    public_fields.get("kid") == Some(Json::string(keys[0].kid)),
  )
  // A malformed jwks object is a configuration error on the provider too.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [],
      issuer_jwks=Some(Json::string("not-an-object")),
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "issuer jwks decrypts request objects with the same controlled inventory" {
  let enc_private = generate_signing_jwk("ES256", "issuer-enc").unwrap()
  let enc_private = issuer_json_variant(
    enc_private,
    { "use": Json::string("enc") },
    [],
  )
  let enc_public = JoseKey::new(enc_private).unwrap().public_json()
  let client = {
    ..demo_client(),
    jose: ClientJose::new(keys=[enc_public]).unwrap(),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    issuer_jwks=Some(issuer_jwks_json([enc_private])),
    features=Features::all_enabled(),
  ).unwrap()
  let engine = issuer_test_engine(provider, test_accounts())
  let encrypted = engine
    .encrypt_for_client(
      client,
      "signed.request.jwt",
      "ECDH-ES",
      "A256GCM",
      Map([]),
    )
    .unwrap()
  assert_eq(
    engine.open_request_object(encrypted).unwrap(),
    "signed.request.jwt",
  )
  // A key id the deployment does not hold is refused, not silently retried.
  let wrong_public = issuer_json_variant(
    enc_public,
    { "kid": Json::string("not-this-kid") },
    [],
  )
  let wrong_client = {
    ..demo_client(),
    client_id: "wrong-kid-client",
    jose: ClientJose::new(keys=[wrong_public]).unwrap(),
  }
  let provider2 = Provider::new(
    "https://id.example.com",
    [client, wrong_client],
    issuer_jwks=Some(issuer_jwks_json([enc_private])),
    features=Features::all_enabled(),
  ).unwrap()
  let engine2 = issuer_test_engine(provider2, test_accounts())
  let wrong_encrypted = engine2
    .encrypt_for_client(
      wrong_client,
      "signed.request.jwt",
      "ECDH-ES",
      "A256GCM",
      Map([]),
    )
    .unwrap()
  assert_true(engine2.open_request_object(wrong_encrypted) is Err(_))
}

///|
test "external signing keys sign through the boundary and failures propagate" {
  let private_jwk = generate_signing_jwk("Ed25519", "external-ed").unwrap()
  guard private_jwk is Object(read_fields) else { fail("key") }
  let d_text = match read_fields.get("d") {
    Some(String(d)) => d
    _ => fail("missing d")
  }
  let secret = issuer_decode_b64(d_text) catch { _ => fail("bad d") }
  let secret_key = @ed25519.PrivateKey::new(secret) catch {
    _ => fail("invalid Ed25519 key")
  }
  let public_jwk = issuer_json_variant(
    private_jwk,
    { "alg": Json::string("Ed25519") },
    ["d"],
  )
  let client = {
    ..demo_client(),
    client_id: "external-client",
    jose: ClientJose::new(id_token_alg="Ed25519").unwrap(),
    response_types: ["code", "code id_token"],
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    external_signing_keys=[
      {
        jwk: public_jwk,
        sign: (alg, input) => {
          ignore(alg)
          Ok(secret_key.sign(input))
        },
      },
    ],
    features=Features::all_enabled(),
  ).unwrap()
  guard provider.issuer_jwks() is Some(jwks) else {
    fail("expected external issuer key")
  }
  let engine = issuer_test_engine(provider, test_accounts())
  let request : AuthorizationRequest = {
    ..valid_request(),
    client_id: "external-client",
    response_type: "code id_token",
    nonce: Some("external-nonce"),
  }
  let uid = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(uid, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let id_token = response.parameter("id_token").unwrap()
  guard issuer_jwt_header(id_token) is Object(header) else { fail("header") }
  assert_eq(header.get("alg"), Some(Json::string("Ed25519")))
  assert_eq(header.get("kid"), Some(Json::string("external-ed")))
  let verifier = JoseKey::new(public_jwk).unwrap()
  assert_true(verifier.verify(id_token, ["Ed25519"]) is Ok(_))
  // The published view of an external key is public only.
  let public_view = jwks.public_json()
  assert_true(
    public_view is { "keys": Array(items), .. } && items.length() == 1,
  )
  assert_false(public_view.stringify().contains("\"d\""))

  // A failing external boundary propagates; there is no fallback to another
  // algorithm or an unsigned token.
  let failing_provider = Provider::new(
    "https://id.example.com",
    [client],
    external_signing_keys=[
      { jwk: public_jwk, sign: (_, _) => Err("KMS unavailable"), },
    ],
    features=Features::all_enabled(),
  ).unwrap()
  let failing_engine = issuer_test_engine(failing_provider, test_accounts())
  let uid2 = failing_engine.begin(request, "browser").unwrap()
  let failed = failing_engine.login(
    uid2,
    "browser",
    Some("demo-user"),
    consent=true,
  )
  assert_true(
    failed
    is Err({ error: "server_error", error_description: "KMS unavailable", }),
  )
  // External keys require the externalSigningSupport feature.
  assert_true(
    Provider::new("https://id.example.com", [client], external_signing_keys=[
      { jwk: public_jwk, sign: (_, _) => Err("unused"), },
    ])
    is Err(
      InvalidConfig(
        "features.externalSigningSupport must be enabled for ExternalSigningKey support",
      ),
    ),
  )
  // External keys must declare use: "sig".
  let no_use = issuer_json_variant(public_jwk, Map([]), ["use"])
  assert_true(
    Provider::new(
      "https://id.example.com",
      [client],
      external_signing_keys=[{ jwk: no_use, sign: (_, _) => Err("unused"), }],
      features=Features::all_enabled(),
    )
    is Err(InvalidConfig(_)),
  )
}
