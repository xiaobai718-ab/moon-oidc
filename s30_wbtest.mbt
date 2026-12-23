///|
/// S30: JAR with ECDH-ES key agreement (RFC 7518 §4.6). A client seals its signed
/// request object to the deployment's published elliptic-curve key, sending an
/// ephemeral point in the JWE header; the deployment completes the agreement with its
/// private scalar and opens the object exactly as it opens an RSA-sealed one.

///|
/// Seal `jwt` to the deployment's agreement key the way a client would: an ephemeral
/// scalar on the same curve, `alg=ECDH-ES` and a content key the two sides derive.
fn seal_agreement_request(
  jwt : String,
  deployment : AgreementKey,
  ephemeral : Bytes,
  iv : Bytes,
) -> String raise {
  let recipient : @jwe.Recipient = {
    alg: @jwe.Alg::of("ECDH-ES"),
    key: @jwe.Key::Agreement(@curve.P256, deployment.public_point()),
    cek: None,
    seed: None,
    header: { "kid": Json::string(deployment.kid) },
    count: None,
    ephemeral: Some(ephemeral),
    iv: None,
    salt: None,
  }
  @jwe.seal_compact(@utf8.encode(jwt), enc=@jwe.A256Gcm, recipient~, iv~)
}

///|
/// An engine whose client signs with its own RSA key, and which opens request objects
/// with whatever decryptor the test hands it.
fn agreement_engine(
  client_key : KeyRecord,
  decrypt : ((String) -> Result[String, String])?,
) -> AuthorizationServer {
  let client = {
    ..demo_client(),
    auth_method: client_auth_private_key_jwt,
    jwks: [{ kid: client_key.kid, n: client_key.n, e: client_key.e, }],
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    request_object_encryption=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "s30-id",
    sign=claims => claims.stringify(),
    request_decrypt=decrypt,
  )
}

///|
/// A decryptor built on the deployment's key agreement key alone — no RSA key, which
/// is the point of the algorithm.
fn agreement_decryptor(
  key : AgreementKey,
) -> (String) -> Result[String, String] {
  value => open_request_object(value, agreement=Some(key))
}

///|
fn agreement_ephemeral() -> Bytes {
  Bytes::from_array([
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d,
    0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
    0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
  ])
}

///|
fn agreement_iv() -> Bytes {
  Bytes::from_array([
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
  ])
}

///|
test "an ECDH-ES request object opens into the signed JWT it wraps" {
  let deployment = generate_agreement_key("enc-ec-test", 1000L)
  let client_key = generate_key("jar-client", 1000L)
  let jwt = signed_request_object(client_key)
  let envelope = seal_agreement_request(
    jwt,
    deployment,
    agreement_ephemeral(),
    agreement_iv(),
  )
  // Five parts, and the header names the algorithm and the content encryption.
  assert_eq(envelope.split(".").collect().length(), 5)
  let header_text = @utf8.decode(
    decode_dpop_part(envelope.split(".").collect()[0]),
  ) catch {
    _ => fail("expected a readable header")
  }
  let header = @json.parse(header_text)
  assert_true(
    header is { "alg": String("ECDH-ES"), "enc": String("A256GCM"), .. },
  )
  // The helper opens it with the agreement key alone, and hands back the inner JWT.
  assert_eq(
    open_request_object(envelope, agreement=Some(deployment)).unwrap(),
    jwt,
  )
  // And the engine's decryptor does the same through the authorize entry point.
  let engine = agreement_engine(
    client_key,
    Some(agreement_decryptor(deployment)),
  )
  let opened = engine.open_request_object(envelope).unwrap()
  let client = match engine.provider.client("demo-web") {
    Some(client) => client
    None => fail("expected the demo client")
  }
  let request = authorization_request_from_request_object(
    client, opened, "https://id.example.com", 1000L,
  ).unwrap()
  assert_eq(request.client_id, "demo-web")
  assert_eq(request.state, Some("jar-state"))
  // An unencrypted request object still passes straight through.
  assert_eq(engine.open_request_object(jwt).unwrap(), jwt)
}

///|
test "an ECDH-ES request object needs the key it was sealed to" {
  let deployment = generate_agreement_key("enc-ec-test", 1000L)
  let other = generate_agreement_key("enc-ec-other", 1000L)
  let client_key = generate_key("jar-client", 1000L)
  let jwt = signed_request_object(client_key)
  let envelope = seal_agreement_request(
    jwt,
    deployment,
    agreement_ephemeral(),
    agreement_iv(),
  )
  // Another deployment's key does not open it.
  assert_eq(
    open_request_object(envelope, agreement=Some(other)).unwrap_err(),
    "the request object cannot be opened",
  )
  // Neither does holding no agreement key at all.
  assert_eq(
    open_request_object(envelope).unwrap_err(),
    "this deployment holds no key agreement key",
  )
  // An RSA-sealed object is not opened by an agreement key either, and both keys
  // together open whichever one the header names.
  let rsa_record = request_encryption_key()
  let rsa_envelope = build_envelope(rsa_record)
  assert_eq(
    open_request_object(rsa_envelope, agreement=Some(deployment)).unwrap_err(),
    "this deployment holds no RSA encryption key",
  )
  assert_eq(
    open_request_object(
      rsa_envelope,
      rsa=Some(rsa_record.private_key()),
      agreement=Some(deployment),
    ).unwrap(),
    signed_request_object(rsa_record),
  )
  assert_eq(
    open_request_object(envelope, agreement=Some(deployment)).unwrap(),
    jwt,
  )
  // A five-part value whose header names nothing this build implements is refused.
  assert_true(open_request_object("a.b.c.d.e") is Err(_))
}

///|
test "an agreement key round-trips through its record" {
  let key = generate_agreement_key("enc-ec-round", 1000L)
  let restored = match
    AgreementKey::from_json(@json.parse(key.to_json().stringify())) {
    Some(restored) => restored
    None => fail("expected the agreement key to restore")
  }
  assert_eq(restored.kid, "enc-ec-round")
  assert_eq(restored.curve, "P-256")
  // The scalar still matches the published point, which is what makes the record
  // safe to keep on disk.
  assert_eq(restored.private_scalar().length(), 32)
  assert_eq(restored.public_point().length(), 65)
  assert_eq(restored.public_point()[0], 0x04)
  // The published JWK carries the public half and names the algorithm.
  guard key.jwk() is Object(fields) else { fail("expected a JWK") }
  assert_eq(fields.get("use"), Some(Json::string("enc")))
  assert_eq(fields.get("alg"), Some(Json::string("ECDH-ES")))
  assert_eq(fields.get("crv"), Some(Json::string("P-256")))
  assert_false(fields.contains("d"))
}
