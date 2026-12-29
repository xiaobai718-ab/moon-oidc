///|
fn mtls_fixture() -> (String, Json) raise {
  let key = @ecdsa.PrivateKey::generate(
    EntropyRecorder::{ log: [], },
    curve=@curve.P256,
  )
  let (x, y) = key.public().xy()
  let der = @x509.self_signed(
    key=@x509.Ec(key),
    cn="client.example",
    serial=b"test",
    not_before=1L,
    not_after=2000L,
  )
  let encode = fn(bytes : BytesView) {
    Json::string(@base64.encode(bytes, url_safe=true, padding=false))
  }
  (
    @x509.pem_wrap(der),
    {
      "kty": "EC",
      "crv": "P-256",
      "x": encode(x),
      "y": encode(y),
      "x5c": [Json::string(@base64.encode(der))],
    },
  )
}

///|
test "self signed mTLS authenticates only a registered certificate without requiring CA authorization" {
  let (pem, public) = mtls_fixture()
  let client = {
    ..demo_client(),
    auth_method: "self_signed_tls_client_auth",
    jose: ClientJose::new(keys=[public]).unwrap(),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    mtls=Some(MtlsOptions::new(self_signed_tls_client_auth=true)),
  ).unwrap()
  assert_true(
    provider.client_auth_methods().contains("self_signed_tls_client_auth"),
  )
  assert_true(
    provider.authenticate_client(
      "demo-web",
      tls_context=Some(MtlsContext::new(pem)),
    )
    is Ok(_),
  )
  assert_true(
    provider.authenticate_client("demo-web")
    is Err({ error: "invalid_client", .. }),
  )
  let (other, _) = mtls_fixture()
  assert_true(
    provider.authenticate_client(
      "demo-web",
      tls_context=Some(MtlsContext::new(other)),
    )
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    provider.authenticate_client(
      "demo-web",
      tls_context=Some(MtlsContext::new("invalid PEM")),
    )
    is Err(_),
  )
}

///|
test "PKI mTLS requires host authorization and subject matching and supports the host callbacks" {
  let (pem, _) = mtls_fixture()
  let client = {
    ..demo_client(),
    auth_method: "tls_client_auth",
    tls_client_subject: Some("CN=client.example"),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    mtls=Some(MtlsOptions::new(tls_client_auth=true)),
  ).unwrap()
  assert_true(
    provider.authenticate_client(
      "demo-web",
      tls_context=Some(
        MtlsContext::new(
          pem,
          authorized=true,
          subject_dn=Some("CN=client.example"),
        ),
      ),
    )
    is Ok(_),
  )
  assert_true(
    provider.authenticate_client(
      "demo-web",
      tls_context=Some(
        MtlsContext::new(pem, subject_dn=Some("CN=client.example")),
      ),
    )
    is Err(_),
  )
  assert_true(
    provider.authenticate_client(
      "demo-web",
      tls_context=Some(
        MtlsContext::new(pem, authorized=true, subject_dn=Some("CN=other")),
      ),
    )
    is Err(_),
  )
  let called = Ref(0)
  let callback_provider = Provider::new(
    "https://id.example.com",
    [client],
    mtls=Some(
      MtlsOptions::new(
        tls_client_auth=true,
        get_certificate=Some(_ => {
          called.val += 1
          Some(pem)
        }),
        certificate_authorized=Some(_ => {
          called.val += 1
          true
        }),
        subject_matches=Some((_, property, expected) => {
          called.val += 1
          property == "tls_client_auth_subject_dn" &&
          expected == "CN=client.example"
        }),
      ),
    ),
  ).unwrap()
  assert_true(
    callback_provider.authenticate_client(
      "demo-web",
      tls_context=Some(MtlsContext::new("opaque host context")),
    )
    is Ok(_),
  )
  assert_eq(called.val, 3)
}

///|
test "TLS subject IP matching normalizes IPv4 compressed IPv6 and mapped addresses" {
  assert_eq(mtls_ip_bytes("192.0.2.1"), Some(b"\xc0\x00\x02\x01"))
  assert_eq(
    mtls_ip_bytes("2001:db8::1"),
    mtls_ip_bytes("2001:0DB8:0:0:0:0:0:1"),
  )
  assert_eq(
    mtls_ip_bytes("::ffff:192.0.2.1"),
    mtls_ip_bytes("0:0:0:0:0:ffff:c000:201"),
  )
  assert_true(mtls_ip_bytes(":::") is None)
  assert_true(mtls_ip_bytes("256.1.2.3") is None)
  assert_true(
    client_tls_selector({
      "tls_client_auth_san_dns": "one",
      "tls_client_auth_san_ip": "192.0.2.1",
    })
    is Err(_),
  )
}

///|
test "PKCE exchange authenticates the TLS context and derives its sender constraint from the certificate" {
  let (pem, public) = mtls_fixture()
  let client = {
    ..demo_client(),
    auth_method: "self_signed_tls_client_auth",
    jose: ClientJose::new(keys=[public]).unwrap(),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    mtls=Some(MtlsOptions::new(self_signed_tls_client_auth=true)),
    certificate_bound_access_tokens=true,
    features=Features::all_enabled(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "mtls-flow-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let code = issue_code(engine)
  let tokens = engine
    .exchange(
      code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      tls_context=Some(MtlsContext::new(pem)),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("access token")
  }
  let expected = certificate_thumbprint(pem).unwrap()
  assert_eq(engine.find_access_token(access).unwrap().cert, Some(expected))
  assert_true(engine.userinfo(access) is Err(_))
  assert_true(engine.userinfo(access, mtls_cert=Some(expected)) is Ok(_))
}
