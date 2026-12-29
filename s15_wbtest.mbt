///|
/// S15: RFC 8707 resource indicators. A token is only ever minted for a resource
/// this deployment registered, and that resource becomes the token audience.

///|
fn resource_engine(
  now : Ref[Int64],
  signed : Array[Json],
) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), confidential_client()],
    resources=["https://api.example.com"],
    // This suite exercises resource binding across rotation. Upstream's default
    // issueRefreshToken skips refresh tokens for audience-bound grants, so the
    // deployment opts in explicitly (lib/helpers/defaults.js#issueRefreshToken).
    issue_refresh_token=Some(_facts => true),
    use_granted_resource=Some((_, _, _) => true),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s15-id-" + count.val.to_string()
    },
    sign=claims => {
      signed.push(claims)
      claims.stringify()
    },
  )
}

///|
/// The audience of the last signed access token.
fn access_audience(signed : Array[Json]) -> String? {
  let mut audience : String? = None
  for claims in signed {
    if claims is { "jti": String(_), "aud": String(value), .. } {
      audience = Some(value)
    }
  }
  audience
}

///|
fn resource_request(resource : String) -> AuthorizationRequest {
  { ..valid_request(), resources: [resource], }
}

///|
test "an authorized resource becomes the access token audience" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  let id = engine
    .begin(resource_request("https://api.example.com"), "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(_), .. } else {
    fail("expected an access token")
  }
  assert_eq(access_audience(signed), Some("https://api.example.com"))
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  // The binding survives rotation and is visible to introspection.
  let rotated = engine.refresh(refresh, "demo-web").unwrap()
  guard rotated is { "access_token": String(next), .. } else {
    fail("expected a rotated token")
  }
  assert_eq(access_audience(signed), Some("https://api.example.com"))
  assert_true(
    engine.introspect(next, "demo-web")
    is { "aud": String("https://api.example.com"), .. },
  )
  // A resource-audience token is not an identity token.
  assert_true(engine.userinfo(next) is Err({ error: "invalid_token", .. }))
}

///|
test "an unregistered or malformed resource is invalid_target" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  for
    resource in [
      "https://evil.example.com", "https://api.example.com#frag", "http://api.example.com",
      "api.example.com",
    ] {
    let outcome = engine.authorize(resource_request(resource), "browser", None)
    guard outcome is Err(Reported(response, error)) else {
      fail("expected a reported error for " + resource)
    }
    assert_eq(error.error, "invalid_target")
    assert_eq(response.parameter("error"), Some("invalid_target"))
  }
  // Without a resource the client itself is the audience, as before.
  assert_eq(access_audience(signed), None)
}

///|
test "the token request cannot substitute another resource" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  let id = engine
    .begin(resource_request("https://api.example.com"), "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier, resources=[
      "https://other.example.com",
    ])
    is Err({ error: "invalid_target", .. }),
  )
}

///|
test "client_credentials names its resource server" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid profile"),
      client_secret=Some("client-secret"),
      resources=["https://api.example.com"],
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  assert_eq(access_audience(signed), Some("https://api.example.com"))
  assert_true(
    engine.introspect(access, "confidential-app")
    is { "aud": String("https://api.example.com"), .. },
  )
  assert_true(
    engine.client_credentials(
      "confidential-app",
      Some("openid"),
      client_secret=Some("client-secret"),
      resources=["https://other.example.com"],
    )
    is Err({ error: "invalid_target", .. }),
  )
}

///|
test "a refresh cannot move to another resource" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  let id = engine
    .begin(resource_request("https://api.example.com"), "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  assert_true(
    engine.refresh(refresh, "demo-web", resources=["https://other.example.com"])
    is Err({ error: "invalid_target", .. }),
  )
  // The rejected attempt must not have spent the token.
  assert_true(engine.refresh(refresh, "demo-web") is Ok(_))
}

///|
test "the configuration lists the accepted resources" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    resources=["https://api.example.com"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(provider.accepts_resource("https://api.example.com"))
  assert_false(provider.accepts_resource("https://other.example.com"))
  // A resource indicator has to be an absolute URI without a fragment.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      resources=["https://api.example.com#frag"],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "the device grant carries its resource into the access token" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  let start = engine
    .device_authorize("demo-web", Some("openid profile"), resources=[
      "https://api.example.com",
    ])
    .unwrap()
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
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  assert_eq(access_audience(signed), Some("https://api.example.com"))
  assert_true(
    engine.introspect(access, "demo-web")
    is { "aud": String("https://api.example.com"), .. },
  )
  // The audience the device grant chose survives rotating its refresh token.
  let rotated = engine.refresh(refresh, "demo-web").unwrap()
  assert_true(rotated is { "access_token": String(_), .. })
  assert_eq(access_audience(signed), Some("https://api.example.com"))
  // An unregistered resource is refused before any user code is issued.
  assert_true(
    engine.device_authorize("demo-web", Some("openid"), resources=[
      "https://other.example.com",
    ])
    is Err({ error: "invalid_target", .. }),
  )
}

///|
/// The `aud` claim of the last signed access token, as the JSON value it was
/// minted with: a string for one audience, an array for several.
fn access_audience_json(signed : Array[Json]) -> Json? {
  let mut audience : Json? = None
  for claims in signed {
    if claims is { "jti": String(_), "aud": audience_value, .. } {
      audience = Some(audience_value)
    }
  }
  audience
}

///|
fn two_resource_engine(
  now : Ref[Int64],
  signed : Array[Json],
) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), confidential_client()],
    resources=["https://api.example.com", "https://b.example.com"],
    issue_refresh_token=Some(_facts => true),
    use_granted_resource=Some((_, _, _) => true),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s15b-id-" + count.val.to_string()
    },
    sign=claims => {
      signed.push(claims)
      claims.stringify()
    },
  )
}

///|
test "multiple granted resources require selecting one access token audience" {
  let signed : Array[Json] = []
  let engine = two_resource_engine(Ref(1000L), signed)
  let request = {
    ..valid_request(),
    resources: ["https://api.example.com", "https://b.example.com"],
  }
  let id = engine.begin(request, "browser").unwrap()
  let first = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_true(
    engine.exchange(
      first.parameter("code").unwrap(),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
    )
    is Err({ error: "invalid_target", .. }),
  )
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let tokens = engine
    .exchange(
      response.parameter("code").unwrap(),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      resources=["https://api.example.com"],
    )
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("tokens")
  }
  assert_eq(
    access_audience_json(signed),
    Some(Json::string("https://api.example.com")),
  )
  assert_true(
    engine.introspect(access, "demo-web")
    is { "aud": String("https://api.example.com"), .. },
  )
  // The refresh grant retains the complete consented resource set.
  let rotated = engine
    .refresh(refresh, "demo-web", resources=["https://b.example.com"])
    .unwrap()
  guard rotated is { "access_token": String(next), .. } else { fail("refresh") }
  assert_eq(
    access_audience_json(signed),
    Some(Json::string("https://b.example.com")),
  )
  assert_true(engine.userinfo(next) is Err({ error: "invalid_token", .. }))
}

///|
test "a repeated resource is one audience" {
  let signed : Array[Json] = []
  let engine = two_resource_engine(Ref(1000L), signed)
  let request = {
    ..valid_request(),
    resources: ["https://api.example.com", "https://api.example.com"],
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  ignore(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier),
  )
  // Naming one server twice is one audience, not an array of two.
  assert_eq(
    access_audience_json(signed),
    Some(Json::string("https://api.example.com")),
  )
}

///|
test "token resource selection allows approved subsets and rejects unresolved multiple targets" {
  let signed : Array[Json] = []
  let engine = two_resource_engine(Ref(1000L), signed)
  let request = {
    ..valid_request(),
    resources: ["https://api.example.com", "https://b.example.com"],
  }
  let first = engine.begin(request, "browser").unwrap()
  let first = engine
    .login(first, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_true(
    engine.exchange(
      first.parameter("code").unwrap(),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      resources=["https://api.example.com"],
    )
    is Ok(_),
  )
  let second = engine.begin(request, "browser").unwrap()
  let second = engine
    .login(second, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_true(
    engine.exchange(
      second.parameter("code").unwrap(),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      resources=["https://b.example.com", "https://api.example.com"],
    )
    is Err({ error: "invalid_target", .. }),
  )
  let third = engine.begin(request, "browser").unwrap()
  let third = engine
    .login(third, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_true(
    engine.exchange(
      third.parameter("code").unwrap(),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      resources=["https://api.example.com", "https://api.example.com"],
    )
    is Ok(_),
  )
}

///|
test "client credentials must target a single resource server" {
  let signed : Array[Json] = []
  let engine = two_resource_engine(Ref(1000L), signed)
  assert_true(
    engine.client_credentials(
      "confidential-app",
      Some("openid"),
      client_secret=Some("client-secret"),
      resources=["https://api.example.com", "https://b.example.com"],
    )
    is Err({ error: "invalid_target", .. }),
  )
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid"),
      client_secret=Some("client-secret"),
      resources=["https://api.example.com"],
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else { fail("token") }
  assert_eq(
    access_audience_json(signed),
    Some(Json::string("https://api.example.com")),
  )
  assert_true(
    engine.introspect(access, "confidential-app")
    is { "aud": String("https://api.example.com"), .. },
  )
  assert_true(
    engine.client_credentials(
      "confidential-app",
      Some("openid"),
      client_secret=Some("client-secret"),
      resources=["https://api.example.com", "https://other.example.com"],
    )
    is Err({ error: "invalid_target", .. }),
  )
}

///|
test "a resource list round-trips through a store record" {
  let several : Map[String, Json] = Map([])
  write_resources(several, ["https://api.example.com", "https://b.example.com"])
  let restored = read_resources(Json::object(several))
  assert_eq(restored, ["https://api.example.com", "https://b.example.com"])
  // A single resource keeps the string form that older snapshots carry, so a
  // document written before multi-resource support still restores.
  let single : Map[String, Json] = Map([])
  write_resources(single, ["https://api.example.com"])
  assert_true(
    Json::object(single)
    is { "resource": String("https://api.example.com"), .. },
  )
  assert_eq(read_resources(Json::object(single)), ["https://api.example.com"])
  assert_eq(read_resources({ "resource": Json::string("urn:example:b") }), [
    "urn:example:b",
  ])
}
