///|
/// S64: rich authorization request type configuration and validators.

///|
test "rich authorization request types accept opaque details" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {
    #|   "richAuthorizationRequests": {
    #|     "enabled": true,
    #|     "types": {"tax_data": {}, "payment_initiation": {}}
    #|   }
    #| },
    #| "clients": [], "users": []}
  let provider = load_config(json, None).unwrap().provider()
  let kinds = provider.rar_types()
  kinds.sort()
  assert_eq(kinds, ["tax_data", "payment_initiation"])
  let configured = Provider::new(
    "https://id.example.com",
    [demo_client()],
    rar_types=["tax_data"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let request = {
    ..valid_request(),
    authorization_details: [
      {
        "type": Json::string("tax_data"),
        "duration_of_access": Json::number(5.0),
      },
    ],
  }
  let validated = configured.validate_authorization(request).unwrap()
  assert_eq(validated.authorization_details.length(), 1)
  let unknown = {
    ..valid_request(),
    authorization_details: [{ "type": Json::string("unknown") }],
  }
  assert_true(
    configured.validate_authorization(unknown)
    is Err({ error: "invalid_authorization_details", .. }),
  )
  let strict = Provider::new(
    "https://id.example.com",
    [demo_client()],
    rar_types=["tax_data"],
    rar_validator=Some((kind, detail) => {
      ignore(kind)
      ignore(detail)
      false
    }),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    strict.validate_authorization(request)
    is Err({ error: "invalid_authorization_details", .. }),
  )
}

///|
test "endpoint error events carry error fields and client id" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let captured : Array[Json] = []
  let _ = provider.on("grant.error", payload => captured.push(payload))
  provider.emit_endpoint_error(
    "grant",
    oauth_error("invalid_client", "Client authentication failed"),
    client_id=Some("demo-web"),
  )
  assert_eq(captured.length(), 1)
  guard captured[0]
    is {
      "event": String("grant.error"),
      "error": String("invalid_client"),
      "error_description": String("Client authentication failed"),
      "client_id": String("demo-web"),
      ..
    } else {
    fail("unexpected endpoint error payload")
  }
}

///|
test "backchannel approval options reach the issued ID token and grant" {
  let provider = Provider::new(
    "https://id.example.com",
    [ciba_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s64-ciba-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let started = engine
    .backchannel_authenticate(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("alice"),
    )
    .unwrap()
  guard started is { "auth_req_id": String(auth_req_id), .. } else {
    fail("expected auth_req_id")
  }
  let rar : Array[Json] = [{ "type": Json::string("tax_data") }]
  match
    engine.ciba_approve(
      auth_req_id,
      "demo-user",
      1000L,
      consent=true,
      acr=Some("urn:example:acr"),
      amr=["pwd", "otp"],
      session_uid=Some("session-1"),
      rar~,
    ) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  let tokens = engine.ciba_token(auth_req_id, "demo-web")
  guard tokens
    is Ok(
      {
        "id_token": String(id_token),
        "authorization_details": Array(details),
        ..
      },
    ) else {
    fail("expected CIBA tokens")
  }
  assert_true(id_token.contains("\"acr\":\"urn:example:acr\""))
  assert_true(id_token.contains("\"amr\":[\"pwd\",\"otp\"]"))
  assert_eq(details.length(), 1)
  guard details[0] is { "type": String(kind), .. } else {
    fail("expected authorization details")
  }
  assert_eq(kind, "tax_data")
}
