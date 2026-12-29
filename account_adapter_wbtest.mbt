///|
test "dynamic account adapter resolves authentication and arbitrary claim data" {
  let record = test_accounts().account("demo-user").unwrap()
  let values : Map[String, Json] = {
    "sub": "demo-user",
    "name": "Dynamic Alice",
    "department": "engineering",
  }
  let store = AccountStore::from_adapter(
    AccountAdapter::new(
      find_account=subject => {
        if subject == record.subject {
          Some(record)
        } else {
          None
        }
      },
      authenticate=(username, password) => {
        if username == "alice" && password == "adapter-password" {
          Some(record)
        } else {
          None
        }
      },
      claims=subject => {
        if subject == record.subject {
          Some(values)
        } else {
          None
        }
      },
      count=() => 1,
    ),
  )
  assert_true(store.authenticate("alice", "adapter-password") is Some(_))
  assert_true(store.authenticate("alice", "wrong") is None)
  assert_true(store.account("unknown") is None)
  assert_eq(store.length(), 1)
  let copy = store.all_claims("demo-user").unwrap()
  copy.clear()
  assert_eq(
    store.all_claims("demo-user").unwrap().get("department"),
    Some(Json::string("engineering")),
  )
  assert_true(store.all_claims("unknown") is None)
}

///|
test "account claims callback receives ID token and UserInfo context through a real engine flow" {
  let account = test_accounts().account("demo-user").unwrap()
  let contexts : Array[AccountClaimsContext] = []
  let accounts = AccountStore::from_adapter(
    AccountAdapter::new(
      find_account=_ => Some(account),
      authenticate=(_, _) => Some(account),
      claims=_ => Some({ "sub": "demo-user" }),
      claims_context=Some(context => {
        contexts.push(context)
        Some({
          "sub": "demo-user",
          "department": "engineering",
          "unrequested": "do not release",
        })
      }),
    ),
  )
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    conform_id_token_claims=false,
    claims=Some({ "openid": ["sub"], "profile": ["department"] }),
  ).unwrap()
  let sequence = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts~,
    clock=() => 1000L,
    random=() => {
      sequence.val += 1
      "adapter-id-" + sequence.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let request = {
    ..valid_request(),
    claims: Some(
      "{\"id_token\":{\"department\":null},\"userinfo\":{\"department\":null}}",
    ),
  }
  let interaction = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(interaction, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let tokens = engine
    .exchange(
      response.parameter("code").unwrap(),
      "demo-web",
      request.redirect_uri,
      verifier,
    )
    .unwrap()
  guard tokens
    is { "access_token": String(access), "id_token": String(id_token), .. } else {
    fail("tokens")
  }
  assert_true(
    @json.parse(id_token) is { "department": String("engineering"), .. },
  )
  let info = engine.userinfo(access).unwrap()
  assert_true(info is { "department": String("engineering"), .. })
  assert_true(
    contexts.any(context => {
      context.purpose == "id_token" && context.client_id == Some("demo-web")
    }),
  )
  assert_true(
    contexts.any(context => {
      context.purpose == "userinfo" && context.token == Some(access)
    }),
  )
  assert_true(contexts.all(context => context.scopes.contains("profile")))
  guard info is Object(fields) else { fail("claims") }
  assert_true(fields.get("unrequested") is None)
}
