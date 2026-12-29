///|
fn resource_client() -> Client {
  {
    ..demo_client(),
    scopes: ["openid", "read", "write"],
    grant_types: ["authorization_code", "client_credentials"],
  }
}

///|
test "OIDC tokens default to UserInfo while explicit resource requests select a granted target" {
  let provider = Provider::new(
    "https://id.example.com",
    [resource_client()],
    features=Features::all_enabled(),
    resource_server_resolver=Some((resource, _) => {
      Ok(ResourceServerInfo::new(resource, ["read"], format="jwt").unwrap())
    }),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "selection-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let request = {
    ..valid_request(),
    scope: "openid read",
    resources: ["https://a.example.com", "https://b.example.com"],
  }
  let first = issue_code_for(engine, request)
  let tokens = engine
    .exchange(first, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(identity), .. } else {
    fail("identity token")
  }
  assert_true(engine.userinfo(identity) is Ok(_))
  assert_eq(engine.find_access_token(identity).unwrap().resources, [])
  let second = issue_code_for(engine, request)
  let tokens = engine
    .exchange(second, "demo-web", request.redirect_uri, verifier, resources=[
      "https://b.example.com",
    ])
    .unwrap()
  guard tokens
    is { "access_token": String(resource), "scope": String("read"), .. } else {
    fail("resource token")
  }
  assert_true(
    @json.parse(resource) is { "aud": String("https://b.example.com"), .. },
  )
  assert_true(engine.userinfo(resource) is Err({ error: "invalid_token", .. }))
}

///|
test "defaultResource and useGrantedResource participate in validation and token selection" {
  let provider = Provider::new(
    "https://id.example.com",
    [resource_client()],
    features=Features::all_enabled(),
    resource_server_resolver=Some((resource, _) => {
      Ok(ResourceServerInfo::new(resource, ["read"]).unwrap())
    }),
    default_resource=Some((_, choices) => {
      Ok(
        match choices {
          Some(resources) => resources.last()
          None => Some("https://default.example.com")
        },
      )
    }),
    use_granted_resource=Some((_, _, _) => true),
  ).unwrap()
  let validated = provider
    .validate_authorization({ ..valid_request(), scope: "openid read", })
    .unwrap()
  assert_eq(validated.resources, ["https://default.example.com"])
  assert_eq(
    provider
    .select_token_resources(
      "demo-web",
      ["https://a.example.com", "https://b.example.com"],
      [],
      ["openid", "read"],
    )
    .unwrap(),
    ["https://b.example.com"],
  )
  assert_true(
    provider.select_token_resources(
      "demo-web",
      ["https://a.example.com"],
      ["https://outside.example.com"],
      ["openid"],
    )
    is Err({ error: "invalid_target", .. }),
  )
}

///|
test "resource resolver controls audience scope TTL and opaque introspection claims" {
  let now = Ref(1000L)
  let signed = Ref(0)
  let observed : Array[AccessTokenContext] = []
  let provider = Provider::new(
    "https://id.example.com",
    [resource_client()],
    features=Features::all_enabled(),
    resource_server_resolver=Some((resource, client) => {
      if resource != "https://api.example.com" || client.client_id != "demo-web" {
        return Err(oauth_error("invalid_target", "Resource policy denied"))
      }
      Ok(
        ResourceServerInfo::new("api-audience", ["read"], ttl=Some(90L)).unwrap(),
      )
    }),
    extra_token_claims=Some(context => {
      observed.push(context)
      Ok({
        "tenant": "demo-tenant",
        "aud": "forbidden replacement",
        "exp": 9999999,
      })
    }),
  ).unwrap()
  let sequence = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      sequence.val += 1
      "resource-id-" + sequence.val.to_string()
    },
    sign=claims => {
      signed.val += 1
      claims.stringify()
    },
  )
  let tokens = engine
    .client_credentials("demo-web", Some("read write"), resources=[
      "https://api.example.com",
    ])
    .unwrap()
  guard tokens
    is {
      "access_token": String(token),
      "expires_in": Number(90.0, ..),
      "scope": String("read"),
      ..
    } else {
    fail("resource token response")
  }
  assert_eq(signed.val, 0)
  assert_eq(observed.length(), 1)
  assert_eq(observed[0].artifact, "ClientCredentials")
  assert_eq(observed[0].scopes, ["read"])
  assert_true(
    engine.introspect(token, "demo-web")
    is {
      "active": True,
      "aud": String("api-audience"),
      "exp": Number(1090.0, ..),
      "tenant": String("demo-tenant"),
      "scope": String("read"),
      ..
    },
  )
  assert_true(
    engine.client_credentials("demo-web", Some("read"), resources=[
      "https://unknown.example.com",
    ])
    is Err({ error: "invalid_target", .. }),
  )
  now.val = 1090L
  assert_true(engine.introspect(token, "demo-web") is { "active": False, .. })
}

///|
test "resource JWT formatter receives final bounded claims and can refuse issuance" {
  let captured = Ref(Json::null())
  let provider = Provider::new(
    "https://id.example.com",
    [resource_client()],
    features=Features::all_enabled(),
    resource_server_resolver=Some((resource, _) => {
      Ok(
        ResourceServerInfo::new(
          resource,
          ["read"],
          format="jwt",
          ttl=Some(30L),
          format_jwt=Some(claims => {
            captured.val = claims
            Ok("formatted.jwt.value")
          }),
        ).unwrap(),
      )
    }),
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "resource-test-entropy",
    sign=_ => "unexpected",
  )
  let tokens = engine
    .client_credentials("demo-web", Some("read write"), resources=[
      "https://api.example.com",
    ])
    .unwrap()
  assert_true(
    tokens
    is {
      "access_token": String("formatted.jwt.value"),
      "expires_in": Number(30.0, ..),
      ..
    },
  )
  assert_true(
    captured.val
    is {
      "aud": String("https://api.example.com"),
      "scope": String("read"),
      "exp": Number(1030.0, ..),
      ..
    },
  )
  let denied = Provider::new(
    "https://id.example.com",
    [resource_client()],
    features=Features::all_enabled(),
    resource_server_resolver=Some((resource, _) => {
      Ok(
        ResourceServerInfo::new(
          resource,
          ["read"],
          format="jwt",
          format_jwt=Some(_ => {
            Err(oauth_error("server_error", "signing failed"))
          }),
        ).unwrap(),
      )
    }),
  ).unwrap()
  let engine = AuthorizationServer::new(
    denied,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "resource-test-entropy",
    sign=_ => "unexpected",
  )
  assert_true(
    engine.client_credentials("demo-web", Some("read"), resources=[
      "https://api.example.com",
    ])
    is Err({ error: "server_error", .. }),
  )
  assert_eq(engine.store.count("access"), 0)
}
