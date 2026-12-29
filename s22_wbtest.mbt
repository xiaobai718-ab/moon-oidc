///|
/// S22: CIBA (OpenID Connect CIBA Core 1.0) in `poll` delivery mode. A client
/// asks the server to authenticate a user it names with a hint, the user approves
/// out of band, and the client collects tokens by polling the token endpoint.

///|
fn ciba_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [ciba_client(), confidential_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s22-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// Start a backchannel request and return its id.
fn ciba_start(engine : AuthorizationServer, scope : String) -> String raise {
  let document = engine
    .backchannel_authenticate(
      "demo-web",
      Some(scope),
      login_hint=Some("demo-user"),
      binding_message=Some("channel-42"),
    )
    .unwrap()
  match document {
    { "auth_req_id": String(id), .. } => id
    _ => fail("expected an auth_req_id")
  }
}

///|
test "an approved backchannel request yields tokens when the client polls" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  let id = ciba_start(engine, "openid profile offline_access")
  // The host can show what it is asking the user to approve.
  assert_true(
    engine.ciba_info(id)
    is Some(
      {
        "client_id": String("demo-web"),
        "binding_message": String("channel-42"),
        ..
      },
    ),
  )
  // Not approved yet, and a second poll inside the interval is slowed down.
  assert_true(
    engine.ciba_token(id, "demo-web")
    is Err({ error: "authorization_pending", .. }),
  )
  assert_true(
    engine.ciba_token(id, "demo-web") is Err({ error: "slow_down", .. }),
  )
  ignore(engine.ciba_approve(id, "demo-user", 1000L, consent=true).unwrap())
  now.val += 11L
  let tokens = engine.ciba_token(id, "demo-web").unwrap()
  guard tokens
    is {
      "access_token": String(access),
      "refresh_token": String(_),
      "id_token": String(id_token),
      ..
    } else {
    fail("expected access, refresh and ID tokens")
  }
  let claims = @json.parse(id_token)
  assert_true(
    claims is { "sub": String("demo-user"), "aud": String("demo-web"), .. },
  )
  // The access token works at UserInfo, and the request is spent: polling a
  // consumed/missing request is invalid_grant, matching upstream
  // findGrantSource/consumeGrantSource (D-047).
  assert_true(engine.userinfo(access) is Ok({ "sub": String("demo-user"), .. }))
  assert_true(
    engine.ciba_token(id, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "a denied backchannel request reports access_denied" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  let id = ciba_start(engine, "openid")
  ignore(engine.ciba_approve(id, "demo-user", 1000L, consent=false).unwrap())
  assert_true(
    engine.ciba_token(id, "demo-web") is Err({ error: "access_denied", .. }),
  )
}

///|
test "an expired backchannel request reports expired_token" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  let id = ciba_start(engine, "openid")
  now.val += Ttl::default().backchannel_authentication_request() + 1L
  assert_true(
    engine.ciba_token(id, "demo-web") is Err({ error: "expired_token", .. }),
  )
  // An expired request can no longer be approved either.
  assert_true(
    engine.ciba_approve(id, "demo-user", 1000L, consent=true)
    is Err({ error: "expired_token", .. }),
  )
}

///|
test "a backchannel request is bound to the client that asked" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  let id = ciba_start(engine, "openid")
  ignore(engine.ciba_approve(id, "demo-user", 1000L, consent=true).unwrap())
  now.val += 11L
  assert_true(
    engine.ciba_token(
      id,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // The rightful client still gets its tokens.
  assert_true(engine.ciba_token(id, "demo-web") is Ok(_))
}

///|
test "a backchannel request needs a hint and a registered scope" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  assert_true(
    engine.backchannel_authenticate("demo-web", Some("openid"))
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.backchannel_authenticate(
      "demo-web",
      Some("admin"),
      login_hint=Some("demo-user"),
    )
    is Err({ error: "invalid_scope", .. }),
  )
  assert_true(
    engine.backchannel_authenticate(
      "unknown-client",
      Some("openid"),
      login_hint=Some("demo-user"),
    )
    is Err({ error: "invalid_client", .. }),
  )
  // A negative lifetime is a request error rather than a silent default.
  assert_true(
    engine.backchannel_authenticate(
      "demo-web",
      Some("openid"),
      login_hint=Some("demo-user"),
      requested_expiry=Some(-1L),
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
/// An engine whose client registered its delivery mode and notification endpoint.
fn notification_engine(
  now : Ref[Int64],
  modes : Array[String],
) -> AuthorizationServer {
  let count = Ref(0)
  let client = {
    ..ciba_client(),
    client_notification_endpoint: Some("https://rp.example/ciba"),
    ciba: CibaClient::new(
      delivery_mode=Some(if modes.contains("ping") { "ping" } else { "poll" }),
    ).unwrap(),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    ciba_delivery_modes=modes,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s22n-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// Start a backchannel request that asks for notification delivery.
fn notification_request(engine : AuthorizationServer) -> String raise {
  let document = engine
    .backchannel_authenticate(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("demo-user"),
      client_notification_token=Some("client-notification-token"),
    )
    .unwrap()
  match document {
    { "auth_req_id": String(id), .. } => id
    _ => fail("expected an auth_req_id")
  }
}

///|
test "ping delivery tells the client and leaves polling intact" {
  let engine = notification_engine(Ref(1000L), ["poll", "ping"])
  let id = notification_request(engine)
  match engine.ciba_approve(id, "demo-user", 1000L, consent=true).unwrap() {
    Ping(endpoint, notification) => {
      assert_eq(endpoint, "https://rp.example/ciba")
      // The notification bearer is the opaque credential the client provided.
      assert_eq(notification, "client-notification-token")
    }
    _ => fail("expected ping delivery")
  }
  // A ping does not spend the request: the client still polls for its tokens.
  assert_true(engine.ciba_token(id, "demo-web") is Ok(_))
}

///|
test "CIBA delivery configuration matches the fixed upstream poll and ping inventory" {
  assert_true(
    Provider::new("https://id.example.com", [ciba_client()], ciba_delivery_modes=[
      "poll", "push",
    ])
    is Err(InvalidConfig(_)),
  )
}

///|
test "poll ignores unused notification credentials and ping requires a registered endpoint" {
  let poll_only = ciba_engine(Ref(1000L))
  let started = poll_only
    .backchannel_authenticate(
      "demo-web",
      Some("openid"),
      login_hint=Some("demo-user"),
      client_notification_token=Some("unused token is ignored"),
    )
    .unwrap()
  guard started is { "auth_req_id": String(id), .. } else { fail("request") }
  assert_true(
    poll_only.ciba_approve(id, "demo-user", 1000L, consent=true) is Ok(PollOnly),
  )
  let missing_endpoint = {
    ..ciba_client(),
    ciba: CibaClient::new(delivery_mode=Some("ping")).unwrap(),
  }
  assert_true(
    Provider::new("https://id.example.com", [missing_endpoint], ciba_delivery_modes=[
      "poll", "ping",
    ])
    is Err(InvalidClient(_)),
  )
}

///|
/// Upstream `lib/actions/authorization/client.js#checkClientGrantType`: the
/// backchannel endpoint refuses a client whose `grant_types` omit the CIBA grant
/// (`urn:openid:params:grant-type:ciba`) instead of creating a request for it.
/// D-047.
test "the backchannel endpoint refuses a client without the CIBA grant" {
  let engine = AuthorizationServer::new(
    Provider::new("https://id.example.com", [demo_client()]).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "d047",
    sign=claims => claims.stringify(),
  )
  let refused = engine.backchannel_authenticate(
    "demo-web",
    Some("openid profile"),
    login_hint=Some("demo-user"),
  )
  guard refused is Err(error) else { fail("expected invalid_request") }
  assert_eq(error.error, "invalid_request")
  assert_true(
    error.error_description.contains(
      "urn:openid:params:grant-type:ciba is not allowed for this client",
    ),
  )
  // Polling with a client that never registered the grant is refused before the
  // request is even looked up (upstream token endpoint grantTypeAllowed check).
  assert_true(
    engine.ciba_token("", "demo-web")
    is Err({ error: "unauthorized_client", .. }),
  )
}
