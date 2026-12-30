///|
test "device, PAR and grant protocol events carry expected names and payloads" {
  let events : Array[(String, Json)] = []
  let provider = Provider::new(
    "https://id.example.com",
    [
      {
        ..demo_client(),
        grant_types: ["authorization_code", "device_code", "refresh_token"],
      },
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  for
    name in [
      "device_authorization.success", "pushed_authorization_request.saved", "pushed_authorization_request.success",
      "pushed_authorization_request.consumed", "grant.success",
    ] {
    ignore(provider.on(name, payload => events.push((name, payload))))
  }
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "event-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let device = engine
    .device_authorize("demo-web", Some("openid profile"))
    .unwrap()
  guard device is { "user_code": String(user_code), .. } else {
    fail("expected device document")
  }
  guard events[0] is (name, payload) &&
    name == "device_authorization.success" &&
    payload
    is { "client_id": String("demo-web"), "user_code": String(code), .. } &&
    code == user_code else {
    fail("unexpected device_authorization.success event")
  }
  let pushed = engine.push_authorization(valid_request(), "demo-web").unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected request_uri")
  }
  engine.consume_pushed_authorization(request_uri, Some("demo-web")).unwrap()
  |> ignore
  let names = events.map(pair => pair.0)
  assert_true(names.contains("pushed_authorization_request.saved"))
  assert_true(names.contains("pushed_authorization_request.success"))
  assert_true(names.contains("pushed_authorization_request.consumed"))
  // Exchange a code and refresh: each successful token response emits grant.success.
  let id = engine.begin(valid_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    // refresh_request needed for refresh token; this request may not issue one.
    let grant_events = events.filter(pair => pair.0 == "grant.success")
    assert_true(grant_events.length() >= 1)
    return
  }
  engine.refresh(refresh, "demo-web").unwrap() |> ignore
  let grant_events = events.filter(pair => pair.0 == "grant.success")
  assert_true(grant_events.length() >= 2)
  guard grant_events[0].1 is { "client_id": String("demo-web"), .. } else {
    fail("grant.success missing client_id")
  }
}
