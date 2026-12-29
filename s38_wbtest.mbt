///|
/// S38: the ECDH-ES key-wrap family (`ECDH-ES+A128KW`/`A192KW`/`A256KW`, RFC 7518 §4.6).
/// Direct agreement derives the content key; the wrapping variants agree a key-encryption
/// key and unwrap a content key the sender chose. Both shapes have to open a request
/// object, because a client may use either.

///|
/// Seal `jwt` with an ECDH-ES key-wrap algorithm: an ephemeral scalar plus a content key
/// the sender picks and the deployment unwraps.
fn seal_wrapped_request(
  jwt : String,
  deployment : AgreementKey,
  alg : String,
  ephemeral : Bytes,
  cek : Bytes,
  iv : Bytes,
) -> String raise {
  let recipient : @jwe.Recipient = {
    alg: @jwe.Alg::of(alg),
    key: @jwe.Key::Agreement(@curve.P256, deployment.public_point()),
    cek: Some(cek),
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
fn wrapped_cek() -> Bytes {
  Bytes::from_array([
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d,
    0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a,
    0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90,
  ])
}

///|
test "every ECDH-ES key-wrap algorithm opens a request object" {
  let deployment = generate_agreement_key("wrap-ec", 1000L)
  let client_key = generate_key("wrap-client", 1000L)
  let jwt = signed_request_object(client_key)
  for alg in ["ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"] {
    let envelope = seal_wrapped_request(
      jwt,
      deployment,
      alg,
      agreement_ephemeral(),
      wrapped_cek(),
      agreement_iv(),
    )
    // The header names the algorithm the deployment has to use.
    let header_text = @utf8.decode(
      decode_dpop_part(envelope.split(".").collect()[0]),
    ) catch {
      _ => fail("expected a readable header")
    }
    let declared = match @json.parse(header_text) {
      { "alg": String(value), .. } => value
      _ => ""
    }
    assert_eq(declared, alg)
    assert_eq(
      open_request_object(envelope, agreement=Some(deployment)).unwrap(),
      jwt,
    )
  }
}

///|
test "a wrapped request object is bound to its key and its algorithm list" {
  let deployment = generate_agreement_key("wrap-ec", 1000L)
  let other = generate_agreement_key("wrap-ec-other", 1000L)
  let client_key = generate_key("wrap-client", 1000L)
  let jwt = signed_request_object(client_key)
  let envelope = seal_wrapped_request(
    jwt,
    deployment,
    "ECDH-ES+A256KW",
    agreement_ephemeral(),
    wrapped_cek(),
    agreement_iv(),
  )
  // Another deployment's key cannot unwrap it.
  assert_eq(
    open_request_object(envelope, agreement=Some(other)).unwrap_err(),
    "the request object cannot be opened",
  )
  // The published list names every algorithm this build opens, and nothing else.
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    request_object_encryption=true,
    enabled_jwa=EnabledJwa::new(
      request_object_encryption_alg=Some(request_object_encryption_algs),
    ).unwrap(),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.metadata()
    is { "request_object_encryption_alg_values_supported": Array(items), .. } else {
    fail("expected the advertised algorithms")
  }
  let advertised : Array[String] = []
  for item in items {
    guard item is String(name) else { fail("expected an algorithm name") }
    advertised.push(name)
  }
  assert_eq(advertised, request_object_encryption_algs)
  assert_true(advertised.contains("ECDH-ES+A256KW"))
}
