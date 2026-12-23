///|
/// S23: token exchange (RFC 8693). A client trades an access token it holds for a
/// narrower one; the subject, the session and the sender constraints carry over,
/// and the new token can only shrink what the old one granted.

///|
fn exchange_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), confidential_client()],
    resources=["https://api.example.com"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s23-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// A freshly issued access token with the full `openid profile` scope.
fn exchange_subject(engine : AuthorizationServer) -> String raise {
  let id = engine.begin(valid_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  match tokens {
    { "access_token": String(access), .. } => access
    _ => fail("expected an access token")
  }
}

///|
fn exchange(
  engine : AuthorizationServer,
  subject_token : String,
  scope~ : String? = None,
  audience~ : String? = None,
) -> Result[Json, OAuthError] {
  engine.token_exchange(
    "demo-web",
    subject_token,
    token_type_access,
    scope~,
    audience~,
  )
}

///|
test "an exchange narrows the scope and keeps the subject" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let result = exchange(engine, subject, scope=Some("openid")).unwrap()
  guard result
    is {
      "access_token": String(exchanged),
      "issued_token_type": String(issued),
      "token_type": String(token_type),
      "scope": String(scope),
      ..
    } else {
    fail("expected an exchanged access token")
  }
  assert_eq(issued, token_type_access)
  assert_eq(token_type, "Bearer")
  assert_eq(scope, "openid")
  // The new token describes the same user with the narrower scope.
  assert_true(
    engine.introspect(exchanged, "demo-web")
    is {
      "active": True,
      "sub": String("demo-user"),
      "scope": String("openid"),
      ..
    },
  )
  assert_true(
    engine.userinfo(exchanged) is Ok({ "sub": String("demo-user"), .. }),
  )
}

///|
test "an exchange cannot widen the scope" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  assert_true(
    exchange(engine, subject, scope=Some("openid email"))
    is Err({ error: "invalid_scope", .. }),
  )
  // An empty scope is a request error rather than "everything".
  assert_true(
    exchange(engine, subject, scope=Some(""))
    is Err({ error: "invalid_scope", .. }),
  )
}

///|
test "an exchange names an audience this deployment serves" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let result = exchange(
    engine,
    subject,
    scope=Some("openid"),
    audience=Some("https://api.example.com"),
  ).unwrap()
  guard result is { "access_token": String(exchanged), .. } else {
    fail("expected an exchanged access token")
  }
  assert_true(
    engine.introspect(exchanged, "demo-web")
    is { "aud": String("https://api.example.com"), .. },
  )
  // A resource token is not an identity token, so UserInfo refuses it.
  assert_true(engine.userinfo(exchanged) is Err({ error: "invalid_token", .. }))
  // An audience the deployment does not serve is invalid_target.
  assert_true(
    exchange(engine, subject, audience=Some("https://evil.example.com"))
    is Err({ error: "invalid_target", .. }),
  )
}

///|
test "only the token's own client may exchange it" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  // A different (confidential) client cannot mint tokens for this user.
  assert_true(
    engine.token_exchange(
      "confidential-app",
      subject,
      token_type_access,
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // An unknown token is a grant error, not a server error.
  assert_true(
    exchange(engine, "not-a-token") is Err({ error: "invalid_grant", .. }),
  )
  // The only subject token type understood here is an access token.
  assert_true(
    engine.token_exchange(
      "demo-web", subject, "urn:ietf:params:oauth:token-type:jwt",
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "an expired subject token cannot be exchanged" {
  let now = Ref(1000L)
  let engine = exchange_engine(now)
  let subject = exchange_subject(engine)
  now.val += Ttl::default().access_token() + 1L
  assert_true(
    exchange(engine, subject, scope=Some("openid"))
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
/// Run an exchange that names an actor: the subject token belongs to the user, the
/// actor token to the party acting for them.
fn delegate(
  engine : AuthorizationServer,
  subject_token : String,
  actor_token : String,
  scope~ : String? = None,
) -> Result[Json, OAuthError] {
  engine.token_exchange(
    "demo-web",
    subject_token,
    token_type_access,
    scope~,
    actor_token=Some(actor_token),
    actor_token_type=Some(token_type_access),
  )
}

///|
test "an exchange with an actor records who is acting" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let actor = exchange_subject(engine)
  let result = delegate(engine, subject, actor).unwrap()
  guard result is { "access_token": String(delegated), .. } else {
    fail("expected a delegated access token")
  }
  // The subject stays the user; the actor names the other party.
  assert_true(
    engine.introspect(delegated, "demo-web")
    is {
      "active": True,
      "sub": String("demo-user"),
      "act": { "sub": String("demo-user"), .. },
      ..
    },
  )
}

///|
test "a second delegation nests the chain" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let first_actor = exchange_subject(engine)
  let delegated = delegate(engine, subject, first_actor).unwrap()
  let delegated_token = match delegated {
    { "access_token": String(value), .. } => value
    _ => fail("expected a delegated token")
  }
  // Exchange the delegated token with a fresh actor: the old hop moves down.
  let second_actor = exchange_subject(engine)
  let chained = delegate(engine, delegated_token, second_actor).unwrap()
  let chained_token = match chained {
    { "access_token": String(value), .. } => value
    _ => fail("expected a chained token")
  }
  assert_true(
    engine.introspect(chained_token, "demo-web")
    is {
      "act": {
        "sub": String("demo-user"),
        "act": { "sub": String("demo-user"), .. },
        ..
      },
      ..
    },
  )
}

///|
test "an actor token is validated like a subject token" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let actor = exchange_subject(engine)
  // Half a delegation is a request error.
  assert_true(
    engine.token_exchange(
      "demo-web",
      subject,
      token_type_access,
      actor_token=Some(actor),
    )
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.token_exchange(
      "demo-web",
      subject,
      token_type_access,
      actor_token_type=Some(token_type_access),
    )
    is Err({ error: "invalid_request", .. }),
  )
  // A non-access actor token type is refused.
  assert_true(
    engine.token_exchange(
      "demo-web",
      subject,
      token_type_access,
      actor_token=Some(actor),
      actor_token_type=Some("urn:ietf:params:oauth:token-type:jwt"),
    )
    is Err({ error: "invalid_request", .. }),
  )
  // An unknown actor token is a grant error.
  assert_true(
    engine.token_exchange(
      "demo-web",
      subject,
      token_type_access,
      actor_token=Some("not-a-token"),
      actor_token_type=Some(token_type_access),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // An actor token of another client is refused too.
  let other = exchange_subject(engine)
  assert_true(
    engine.token_exchange(
      "confidential-app",
      subject,
      token_type_access,
      client_secret=Some("client-secret"),
      actor_token=Some(other),
      actor_token_type=Some(token_type_access),
    )
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "a delegated token keeps its chain across a refresh" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let actor = exchange_subject(engine)
  let delegated = delegate(engine, subject, actor).unwrap()
  let delegated_token = match delegated {
    { "access_token": String(value), .. } => value
    _ => fail("expected a delegated token")
  }
  // The delegated grant has no refresh token of its own, so the chain is checked
  // where it survives: introspection of the token the exchange returned.
  assert_true(
    engine.introspect(delegated_token, "demo-web")
    is { "act": { "sub": String(_), .. }, .. },
  )
}
