///|
async test "CIBA async hooks resolve hints validate policy and trigger the identified account" {
  let engine = notification_engine(Ref(1000L), ["poll"])
  let seen : Array[CibaContext] = []
  engine.set_ciba_hooks(
    CibaHooks::new(
      resolve_hint=Some((context, kind, value) => {
        assert_eq(kind, "login_hint_token")
        assert_eq(value, "opaque-hint")
        assert_eq(context.client.client_id, "demo-web")
        Ok(Some("demo-user"))
      }),
      validate=Some(context => {
        assert_eq(
          context.parameters.get("request_context"),
          Some(Json::string("device-context")),
        )
        Ok(())
      }),
      trigger=Some((context, account) => {
        @async.sleep(1)
        assert_eq(account.subject, "demo-user")
        seen.push(context)
        Ok(())
      }),
    ),
  )
  let result = engine
    .backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint_token=Some("opaque-hint"),
      request_context=Some("device-context"),
    )
    .unwrap()
  guard result is { "auth_req_id": String(id), .. } else { fail("request") }
  assert_eq(seen.length(), 1)
  assert_eq(seen[0].auth_req_id, Some(id))
  assert_eq(seen[0].account_id, Some("demo-user"))
  assert_true(
    engine.ciba_token(id, "demo-web")
    is Err({ error: "authorization_pending", .. }),
  )
  assert_true(
    engine.ciba_approve(id, "demo-user-2", 1000L, consent=true) is Err(_),
  )
  assert_true(
    engine.ciba_approve(id, "demo-user", 1000L, consent=true) is Ok(PollOnly),
  )
  assert_true(
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("alice"),
      id_token_hint=Some("other"),
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
async test "CIBA default binding rules and trigger failures reject without orphaning a request" {
  let engine = notification_engine(Ref(1000L), ["poll"])
  assert_true(
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("alice"),
      binding_message=Some("contains spaces"),
    )
    is Err({ error: "invalid_binding_message", .. }),
  )
  engine.set_ciba_hooks(
    CibaHooks::new(
      trigger=Some((_, _) => {
        Err(
          oauth_error("temporarily_unavailable", "Device delivery unavailable"),
        )
      }),
    ),
  )
  assert_true(
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("alice"),
    )
    is Err({ error: "temporarily_unavailable", .. }),
  )
  assert_eq(engine.store.count("ciba"), 0)
}

///|
async test "CIBA user-code verifier sees the identified account before device delivery" {
  let engine = notification_engine(Ref(1000L), ["poll"])
  let calls : Array[String] = []
  engine.set_ciba_hooks(
    CibaHooks::new(
      verify_user_code=Some(context => {
        assert_eq(context.account_id, Some("demo-user"))
        calls.push("verify")
        if context.parameters.get("user_code") == Some(Json::string("CODE-42")) {
          Ok(())
        } else {
          Err(oauth_error("invalid_user_code", "Incorrect user code"))
        }
      }),
      trigger=Some((_, _) => {
        calls.push("trigger")
        Ok(())
      }),
    ),
  )
  assert_true(
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("alice"),
      user_code=Some("wrong"),
    )
    is Err({ error: "invalid_user_code", .. }),
  )
  assert_eq(engine.store.count("ciba"), 0)
  assert_true(
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("alice"),
      user_code=Some("CODE-42"),
    )
    is Ok(_),
  )
  assert_eq(calls, ["verify", "verify", "trigger"])
}

///|
async test "CIBA notification failure leaves an explicit retryable outbox entry with the original bearer" {
  let engine = notification_engine(Ref(1000L), ["poll", "ping"])
  let count = Ref(0)
  let request_id = Ref("")
  engine.set_ciba_hooks(
    CibaHooks::new(
      notify=Some((endpoint, token, body) => {
        assert_eq(endpoint, "https://rp.example/ciba")
        assert_eq(token, "client-notification-token")
        assert_true(
          body is { "auth_req_id": String(id), .. } && id == request_id.val,
        )
        count.val += 1
        if count.val == 1 {
          Err(
            oauth_error("temporarily_unavailable", "notification unavailable"),
          )
        } else {
          Ok(())
        }
      }),
    ),
  )
  let id = notification_request(engine)
  request_id.val = id
  assert_true(
    engine.ciba_approve_async(id, "demo-user", 1000L, consent=true) is Err(_),
  )
  assert_eq(engine.store.count("ciba_notification"), 1)
  let restarted = notification_engine(Ref(1000L), ["poll", "ping"])
  restarted.restore(engine.snapshot()).unwrap()
  restarted.set_ciba_hooks(engine.ciba_hooks.unwrap())
  assert_true(restarted.deliver_ciba_notification(id).unwrap())
  assert_eq(restarted.store.count("ciba_notification"), 0)
  assert_true(!restarted.deliver_ciba_notification(id).unwrap())
  assert_true(restarted.ciba_token(id, "demo-web") is Ok(_))
}

///|
async test "foreground CIBA notification and retry worker cannot deliver the same request concurrently" {
  let engine = notification_engine(Ref(1000L), ["poll", "ping"])
  let calls = Ref(0)
  engine.set_ciba_hooks(
    CibaHooks::new(
      notify=Some((_, _, _) => {
        calls.val += 1
        @async.sleep(20)
        Ok(())
      }),
    ),
  )
  (engine.store.put)(store_key("ciba_notification", "concurrent"), {
    "endpoint": "https://rp.example/ciba",
    "token": "original-token",
    "body": { "auth_req_id": "concurrent" },
    "expires": 2000,
  })
  @async.with_task_group(group => {
    let first = group.spawn(() => engine.deliver_ciba_notification("concurrent"))
    @async.sleep(1)
    assert_true(!engine.deliver_ciba_notification("concurrent").unwrap())
    assert_true(first.wait().unwrap())
  })
  assert_eq(calls.val, 1)
}
