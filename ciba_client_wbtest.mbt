///|
test "CIBA registration requires a configured delivery mode and a callback endpoint for ping" {
  let client = ciba_client()
  assert_true(
    Provider::new("https://id.example.com", [
      { ..client, ciba: CibaClient::default(), },
    ])
    is Err(_),
  )
  assert_true(CibaClient::new(delivery_mode=Some("push")) is Err(_))
  assert_true(CibaClient::new(request_signing_alg=Some("HS256")) is Err(_))
  let ping = {
    ..client,
    ciba: CibaClient::new(delivery_mode=Some("ping")).unwrap(),
  }
  assert_true(
    Provider::new("https://id.example.com", [ping], ciba_delivery_modes=[
      "poll", "ping",
    ])
    is Err(_),
  )
  let ping = {
    ..ping,
    client_notification_endpoint: Some("https://rp.example/callback"),
  }
  assert_true(
    Provider::new("https://id.example.com", [ping], ciba_delivery_modes=["poll"])
    is Err(_),
  )
  assert_true(
    Provider::new("https://id.example.com", [ping], ciba_delivery_modes=["ping"])
    is Ok(_),
  )
  let restored = client_restore(client_entry(ping)).unwrap()
  assert_eq(restored.ciba, ping.ciba)
  assert_eq(
    restored.client_notification_endpoint,
    ping.client_notification_endpoint,
  )
}

///|
test "CIBA ping bearer accepts the upstream alphabet and rejects header injection and overlong credentials" {
  assert_true(valid_notification_bearer("abc.AZ09_~+/-=="))
  for
    invalid in [
      "",
      "=",
      "a=b",
      "a b",
      "abc\r\nX: injected",
      "含中文",
      "a".repeat(1025),
    ] {
    assert_true(!valid_notification_bearer(invalid))
  }
  assert_true(valid_notification_bearer("a".repeat(1024)))
  let engine = notification_engine(Ref(1000L), ["ping"])
  for token in [None, Some("bad\r\ntoken")] {
    assert_true(
      engine.backchannel_authenticate(
        "demo-web",
        Some("openid"),
        login_hint=Some("demo-user"),
        client_notification_token=token,
      )
      is Err({ error: "invalid_request", .. }),
    )
  }
}

///|
test "CIBA Request Object uses its own registered algorithm and requires the four upstream claims" {
  let key = JoseKey::new(generate_signing_jwk("ES256", "ciba-signing").unwrap()).unwrap()
  let client = {
    ..ciba_client(),
    jose: ClientJose::new(keys=[key.public_json()]).unwrap(),
    request_object_signing_alg: Some("RS256"),
    ciba: CibaClient::new(
      delivery_mode=Some("poll"),
      request_signing_alg=Some("ES256"),
    ).unwrap(),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
  ).unwrap()
  let fields : Map[String, Json] = {
    "iss": "demo-web",
    "aud": "https://id.example.com",
    "exp": 1100,
    "iat": 1000,
    "nbf": 999,
    "jti": "ciba-jti",
    "scope": "openid",
    "login_hint": "alice",
  }
  let sign = () => key.sign(Json::object(fields), "ES256").unwrap()
  assert_true(provider.ciba_request_object(client, sign(), 1000L) is Ok(_))
  for name in ["exp", "iat", "nbf", "jti"] {
    let original = fields.get(name).unwrap()
    fields.remove(name)
    assert_true(
      provider.ciba_request_object(client, sign(), 1000L)
      is Err({ error: "invalid_request", .. }),
    )
    fields[name] = original
  }
  fields["nbf"] = 1200
  assert_true(provider.ciba_request_object(client, sign(), 1000L) is Err(_))
  fields["nbf"] = 999
  // The upstream JWT assertion only checks future iat when exp is absent.
  fields["iat"] = 1200
  assert_true(provider.ciba_request_object(client, sign(), 1000L) is Ok(_))
  fields["client_id"] = "another-client"
  assert_true(provider.ciba_request_object(client, sign(), 1000L) is Err(_))
  fields.remove("client_id")
  fields["request_uri"] = "https://rp.example/request"
  assert_true(provider.ciba_request_object(client, sign(), 1000L) is Err(_))
  assert_true(
    provider.ciba_request_object(client, "a.b.c.d.e", 1000L) is Err(_),
  )
}
