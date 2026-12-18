///|
/// S47: upstream-shaped protocol events. Listeners registered through
/// `Provider::on` receive a JSON payload, model lifecycle names follow upstream
/// (`*.saved` for the first storage of a token, `*.issued` only for structured
/// access tokens), and the device-code and replay-detection events are reported.

///|
fn s47_last(seen : Array[(String, Json)], name : String) -> Json? {
  let mut found : Json? = None
  for (event, payload) in seen {
    if event == name {
      found = Some(payload)
    }
  }
  found
}

///|
test "Provider::on listeners receive lifecycle events with JSON payloads" {
  let provider = provider()
  let seen : Array[(String, Json)] = []
  ignore(
    provider
    .on("session.saved", payload => seen.push(("session.saved", payload)))
    .on("session.destroyed", payload => {
      seen.push(("session.destroyed", payload))
    })
    .on("interaction.started", payload => {
      seen.push(("interaction.started", payload))
    })
    .on("interaction.ended", payload => {
      seen.push(("interaction.ended", payload))
    })
    .on("authorization_code.saved", payload => {
      seen.push(("authorization_code.saved", payload))
    })
    .on("authorization_code.consumed", payload => {
      seen.push(("authorization_code.consumed", payload))
    })
    .on("access_token.issued", payload => {
      seen.push(("access_token.issued", payload))
    })
    .on("refresh_token.saved", payload => {
      seen.push(("refresh_token.saved", payload))
    })
    .on("refresh_token.consumed", payload => {
      seen.push(("refresh_token.consumed", payload))
    })
    .on("grant.revoked", payload => seen.push(("grant.revoked", payload))),
  )
  let observed : Array[String] = []
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s47-event-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    observe=Some(event => observed.push(event)),
  )
  let session = engine.open_session("demo-user")
  match s47_last(seen, "session.saved") {
    Some(
      {
        "event": String(event),
        "subject": String(subject),
        "sid": String(sid),
        ..
      },
    ) => {
      assert_eq(event, "session.saved")
      assert_eq(subject, "demo-user")
      assert_eq(sid, session.sid)
    }
    _ => fail("expected a session.saved payload")
  }
  let id = engine.begin(refresh_request(), "browser").unwrap()
  match s47_last(seen, "interaction.started") {
    Some(
      {
        "event": String("interaction.started"),
        "client_id": String(client),
        ..
      },
    ) => assert_eq(client, "demo-web")
    _ => fail("expected an interaction.started payload")
  }
  let response = engine
    .login(
      id,
      "browser",
      Some("demo-user"),
      consent=true,
      session_id=Some(session.sid),
    )
    .unwrap()
  let code = response.parameter("code").unwrap()
  match s47_last(seen, "interaction.ended") {
    Some({ "client_id": String(client), "subject": String(subject), .. }) => {
      assert_eq(client, "demo-web")
      assert_eq(subject, "demo-user")
    }
    _ => fail("expected an interaction.ended payload")
  }
  match s47_last(seen, "authorization_code.saved") {
    Some({ "client_id": String(client), "subject": String(subject), .. }) => {
      assert_eq(client, "demo-web")
      assert_eq(subject, "demo-user")
    }
    _ => fail("expected an authorization_code.saved payload")
  }
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  assert_true(
    s47_last(seen, "authorization_code.consumed")
    is Some({ "subject": String("demo-user"), .. }),
  )
  assert_true(
    s47_last(seen, "access_token.issued")
    is Some({ "client_id": String("demo-web"), .. }),
  )
  match s47_last(seen, "refresh_token.saved") {
    Some({ "client_id": String(client), "grant_id": String(grant), .. }) => {
      assert_eq(client, "demo-web")
      assert_true(!grant.is_empty())
    }
    _ => fail("expected a refresh_token.saved payload")
  }
  ignore(engine.refresh(refresh, "demo-web").unwrap())
  assert_true(
    s47_last(seen, "refresh_token.consumed")
    is Some({ "subject": String("demo-user"), .. }),
  )
  engine.revoke(refresh, "demo-web")
  assert_true(
    s47_last(seen, "grant.revoked") is Some({ "grant_id": String(grant), .. }) &&
    !grant.is_empty(),
  )
  // The observe port still receives the upstream event names.
  assert_true(observed.contains("session.saved"))
  assert_true(observed.contains("grant.revoked"))
  // `off` stops delivery for one event without touching the others.
  let started_before = seen
    .filter(entry => entry.0 == "interaction.started")
    .length()
  provider.off("interaction.started")
  ignore(engine.begin(valid_request(), "browser-2").unwrap())
  let started_after = seen
    .filter(entry => entry.0 == "interaction.started")
    .length()
  assert_eq(started_after, started_before)
  engine.close_session(session.sid)
  assert_true(
    s47_last(seen, "session.destroyed") is Some({ "sid": String(sid), .. }) &&
    sid == session.sid,
  )
}

///|
test "device codes report saved, consumed and destroyed events" {
  let provider = provider()
  let saved = Ref(0)
  let consumed = Ref(0)
  let destroyed = Ref(0)
  ignore(
    provider
    .on("device_code.saved", _ => saved.val += 1)
    .on("device_code.consumed", _ => consumed.val += 1)
    .on("device_code.destroyed", _ => destroyed.val += 1),
  )
  let now = Ref(1000L)
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s47-device-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let start = engine
    .device_authorize("demo-web", Some("openid profile"))
    .unwrap()
  guard start
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  assert_eq(saved.val, 1)
  engine.device_approve(user_code, "demo-user", 1000L, consent=true).unwrap()
  ignore(engine.device_token(device_code, "demo-web").unwrap())
  assert_eq(consumed.val, 1)
  assert_eq(destroyed.val, 0)
  // An expired device code is destroyed when it is next encountered.
  let second = engine.device_authorize("demo-web", Some("openid")).unwrap()
  guard second is { "user_code": String(second_code), .. } else {
    fail("expected a device authorization")
  }
  now.val = 1000L + 601L
  assert_true(
    engine.device_approve(second_code, "demo-user", 1000L, consent=true)
    is Err({ error: "expired_token", .. }),
  )
  assert_eq(destroyed.val, 1)
}

///|
test "client assertion replay detection emits saved events" {
  let provider = provider()
  let saved : Array[Json] = []
  ignore(provider.on("replay_detection.saved", payload => saved.push(payload)))
  let claims : AssertionClaims = { jti: "assertion-jti", expires: 1300L, }
  assert_true(provider.remember_assertion("demo-web", claims, 1000L))
  assert_false(provider.remember_assertion("demo-web", claims, 1000L))
  assert_eq(saved.length(), 1)
  match saved[0] {
    {
      "event": String("replay_detection.saved"),
      "iss": String("https://id.example.com"),
      "jti": String(key),
      ..
    } => assert_eq(key, "demo-web|assertion-jti")
    _ => fail("expected a replay_detection.saved payload")
  }
}
