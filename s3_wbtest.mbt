///|
test "client_credentials issues an access token only for confidential clients" {
  let engine = mixed_engine(Ref(1000L))
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid profile"),
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard tokens
    is {
      "access_token": String(access),
      "token_type": String("Bearer"),
      "scope": String("openid profile"),
      ..
    } else {
    fail("expected a client-credentials token")
  }
  guard tokens is Object(fields) else { fail("expected an object") }
  assert_false(fields.contains("refresh_token"))
  assert_false(fields.contains("id_token"))
  assert_true(
    engine.introspect(access, "confidential-app")
    is { "active": True, "sub": String("confidential-app"), .. },
  )
  // Public clients and bad credentials are refused before any token exists.
  assert_true(
    engine.client_credentials("demo-web", None)
    is Err({ error: "unauthorized_client", .. }),
  )
  assert_true(
    engine.client_credentials(
      "confidential-app",
      None,
      client_secret=Some("wrong"),
    )
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    engine.client_credentials(
      "confidential-app",
      Some("openid admin"),
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_scope", .. }),
  )
}

///|
test "device authorization polls pending, slow_down and then issues tokens" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  // Upstream issues a device-grant refresh token only for offline_access.
  let start = engine
    .device_authorize("demo-web", Some("openid profile offline_access"))
    .unwrap()
  guard start
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      "verification_uri": String(uri),
      "verification_uri_complete": String(complete),
      "expires_in": Number(expires, ..),
      ..
    } else {
    fail("expected a device authorization")
  }
  // Upstream's device authorization response carries no `interval` and no `scope`
  // (lib/actions/authorization/device.js#deviceAuthorizationResponse).
  assert_eq(uri, "https://id.example.com/device")
  assert_true(complete.has_prefix(uri + "?user_code="))
  assert_eq(expires.to_int(), 600)
  let info = engine.device_info(user_code).unwrap()
  assert_eq(info.client_id, "demo-web")
  assert_eq(info.status, "pending")
  assert_true(
    engine.device_token(device_code, "demo-web")
    is Err({ error: "authorization_pending", .. }),
  )
  assert_true(
    engine.device_token(device_code, "demo-web")
    is Err({ error: "slow_down", .. }),
  )
  now.val = 1010L
  engine.device_approve(user_code, "demo-user", 1000L, consent=true).unwrap()
  let tokens = engine.device_token(device_code, "demo-web").unwrap()
  guard tokens
    is {
      "access_token": String(access),
      "refresh_token": String(_),
      "id_token": String(_),
      ..
    } else {
    fail("expected device tokens")
  }
  assert_true(engine.userinfo(access) is Ok(_))
  // An approved device grant is consumed exactly once.
  assert_true(
    engine.device_token(device_code, "demo-web")
    is Err({ error: "expired_token", .. }),
  )
}

///|
test "device authorization reports access_denied and expired_token" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let first = engine.device_authorize("demo-web", Some("openid")).unwrap()
  guard first
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  engine.device_approve(user_code, "demo-user", 1000L, consent=false).unwrap()
  assert_true(
    engine.device_token(device_code, "demo-web")
    is Err({ error: "access_denied", .. }),
  )
  let second = engine.device_authorize("demo-web", Some("openid")).unwrap()
  guard second
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  now.val = 1601L
  assert_true(
    engine.device_token(device_code, "demo-web")
    is Err({ error: "expired_token", .. }),
  )
  assert_true(engine.device_info(user_code) is None)
}

///|
test "device token is bound to the client that requested it" {
  let engine = mixed_engine(Ref(1000L))
  let start = engine.device_authorize("demo-web", Some("openid")).unwrap()
  guard start is { "device_code": String(device_code), .. } else {
    fail("expected a device authorization")
  }
  assert_true(
    engine.device_token(
      device_code,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "device scopes default to the client scopes and profile-only omits ID Token" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let start = engine.device_authorize("demo-web", None).unwrap()
  guard start
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  engine.device_approve(user_code, "demo-user", 1000L, consent=true).unwrap()
  let tokens = engine.device_token(device_code, "demo-web").unwrap()
  guard tokens is { "id_token": String(_), .. } else {
    fail("openid device tokens carry an ID Token")
  }
  let profile_start = engine
    .device_authorize("demo-web", Some("profile"))
    .unwrap()
  guard profile_start
    is {
      "device_code": String(profile_code),
      "user_code": String(profile_user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  engine
  .device_approve(profile_user_code, "demo-user", 1000L, consent=true)
  .unwrap()
  now.val = 1010L
  let profile_tokens = engine.device_token(profile_code, "demo-web").unwrap()
  guard profile_tokens is Object(fields) else {
    fail("expected a token response")
  }
  assert_false(fields.contains("id_token"))
  assert_true(fields.contains("access_token"))
}
