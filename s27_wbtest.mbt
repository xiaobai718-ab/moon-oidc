///|
/// S27: encrypted request objects (RFC 9101 §5.3). A client seals its signed
/// request object to the deployment's published encryption key; the engine opens
/// it with the host-supplied decryptor and then verifies the inner JWT exactly as
/// it would an unencrypted one.

///|
/// The deployment's encryption key pair, as the host would keep it.
fn request_encryption_key() -> KeyRecord raise {
  generate_key("enc-test", 1000L)
}

///|
/// Seal `jwt` to the encryption key the way a relying party would.
fn seal_request_object(
  jwt : String,
  record : KeyRecord,
  iv : Bytes,
  cek : Bytes,
  seed : Bytes,
) -> String raise {
  let modulus = decode_key_part(record.n)
  let exponent = decode_key_part(record.e)
  let public = @rsa.PublicKey::new(modulus, exponent)
  let recipient : @jwe.Recipient = {
    alg: @jwe.Alg::of("RSA-OAEP-256"),
    key: @jwe.Key::Rsa(public),
    cek: Some(cek),
    seed: Some(seed),
    header: { "kid": Json::string(record.kid) },
    count: None,
    ephemeral: None,
    iv: None,
    salt: None,
  }
  @jwe.seal_compact(@utf8.encode(jwt), enc=@jwe.A256Gcm, recipient~, iv~)
}

///|
/// A decryptor built on the deployment's private key.
fn decrypt_with(
  record : KeyRecord,
) -> ((String) -> Result[String, String]) raise {
  let key = record.private_key()
  value => {
    let plain = @jwe.decrypt(
      value,
      key=@jwe.Identity::Rsa(key),
      alg=@jwe.Alg::of("RSA-OAEP-256"),
      enc=@jwe.A256Gcm,
    ) catch {
      _ => return Err("cannot open the request object")
    }
    let text = @utf8.decode(plain) catch { _ => return Err("not UTF-8") }
    Ok(text)
  }
}

///|
fn encrypted_request_engine(
  record : KeyRecord,
  decrypt : ((String) -> Result[String, String])?,
) -> AuthorizationServer {
  // The client signs its request object with the key it registered, and the
  // deployment publishes the matching encryption key.
  let client = {
    ..demo_client(),
    auth_method: client_auth_private_key_jwt,
    jwks: [{ kid: record.kid, n: record.n, e: record.e, }],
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
    random=() => "s27-id",
    sign=claims => claims.stringify(),
    request_decrypt=decrypt,
  )
}

///|
test "an encrypted request object opens into the signed JWT it wraps" {
  let record = request_encryption_key()
  let engine = encrypted_request_engine(record, Some(decrypt_with(record)))
  let envelope = build_envelope(record)
  // Five parts: the client encrypted the object rather than only signing it.
  assert_eq(envelope.split(".").collect().length(), 5)
  let jwt = engine.open_request_object(envelope).unwrap()
  assert_eq(jwt.split(".").collect().length(), 3)
  let client = match engine.provider.client("demo-web") {
    Some(client) => client
    None => fail("expected the demo client")
  }
  let request = authorization_request_from_request_object(
    client, jwt, "https://id.example.com", 1000L,
  ).unwrap()
  assert_eq(request.client_id, "demo-web")
  assert_eq(request.state, Some("jar-state"))
  // An unencrypted object passes through untouched.
  assert_eq(engine.open_request_object(jwt).unwrap(), jwt)
}

///|
test "an encrypted request object needs a deployment key" {
  let record = request_encryption_key()
  let envelope = build_envelope(record)
  let closed = encrypted_request_engine(record, None)
  assert_true(
    closed.open_request_object(envelope)
    is Err({ error: "invalid_request", .. }),
  )
  let failing = encrypted_request_engine(record, Some(_ => Err("no key")))
  assert_true(
    failing.open_request_object(envelope)
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    closed.open_request_object("a.b.c.d.e.f")
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "the deployment advertises request object encryption only when it can" {
  let with_key = Provider::new(
    "https://id.example.com",
    [demo_client()],
    request_object_encryption=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    with_key.metadata()
    is {
      "request_object_encryption_alg_values_supported": [
        String("A128KW"),
        String("A256KW"),
        String("ECDH-ES"),
        String("RSA-OAEP"),
        String("RSA-OAEP-256"),
        String("dir"),
      ],
      "request_object_encryption_enc_values_supported": [
        String("A128CBC-HS256"),
        String("A128GCM"),
        String("A256CBC-HS512"),
        String("A256GCM"),
      ],
      ..
    },
  )
  let without = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::new(encryption=Some(false), base=Features::all_enabled()).unwrap(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let fields = match without.metadata() {
    Object(fields) => fields
    _ => fail("expected metadata")
  }
  assert_false(
    fields.contains("request_object_encryption_alg_values_supported"),
  )
}

///|
/// A signed request object for the demo client, signed by the key it registered.
fn signed_request_object(record : KeyRecord) -> String raise {
  let header : Json = { "alg": "RS256", "typ": "JWT", "kid": record.kid }
  let claims : Json = {
    "iss": "demo-web",
    "aud": "https://id.example.com",
    "client_id": "demo-web",
    "redirect_uri": "http://127.0.0.1:8080/callback",
    "response_type": "code",
    "scope": "openid",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    "code_challenge_method": "S256",
    "iat": 1000,
    "exp": 1300,
    "state": "jar-state",
  }
  let encoded_header = @base64.encode(
    @utf8.encode(header.stringify()),
    padding=false,
    url_safe=true,
  )
  let encoded_claims = @base64.encode(
    @utf8.encode(claims.stringify()),
    padding=false,
    url_safe=true,
  )
  let input = encoded_header + "." + encoded_claims
  let key = record.private_key()
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
fn build_envelope(record : KeyRecord) -> String raise {
  let jwt = signed_request_object(record)
  let iv = Bytes::from_array([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
  ])
  let cek = Bytes::from_array([
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a,
    0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
  ])
  let seed = Bytes::from_array([
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
    0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a,
    0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60,
  ])
  seal_request_object(jwt, record, iv, cek, seed)
}
