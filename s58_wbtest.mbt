///|
/// S58: upstream `configuration.extraParams` — recognized extra authorization
/// request parameters survive validation and reach the interaction view.

///|
test "extraParams config accepts array and object forms" {
  let array_form =
    #|{"issuer": "https://id.example.com",
    #| "extraParams": ["foo", "bar"],
    #| "clients": [], "users": []}
  let provider = load_config(array_form, None).unwrap().provider()
  assert_eq(provider.extra_params(), ["foo", "bar"])
  let object_form =
    #|{"issuer": "https://id.example.com",
    #| "extraParams": {"foo": null, "bar": null},
    #| "clients": [], "users": []}
  let provider2 = load_config(object_form, None).unwrap().provider()
  let names = provider2.extra_params()
  names.sort()
  assert_eq(names, ["bar", "foo"])
  let bad_array =
    #|{"issuer": "https://id.example.com", "extraParams": [1],
    #| "clients": [], "users": []}
  assert_true(load_config(bad_array, None) is Err(InvalidConfig(_)))
  let bad_object =
    #|{"issuer": "https://id.example.com", "extraParams": {"foo": "x"},
    #| "clients": [], "users": []}
  assert_true(load_config(bad_object, None) is Err(InvalidConfig(_)))
  let bad_shape =
    #|{"issuer": "https://id.example.com", "extraParams": "foo",
    #| "clients": [], "users": []}
  assert_true(load_config(bad_shape, None) is Err(InvalidConfig(_)))
  let empty_name =
    #|{"issuer": "https://id.example.com", "extraParams": [""],
    #| "clients": [], "users": []}
  assert_true(load_config(empty_name, None) is Err(InvalidConfig(_)))
}

///|
test "extraParams keeps configured request parameters and drops others" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    extra_params=["foo", "bar"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let request = {
    ..valid_request(),
    extra: {
      "foo": Json::string("one"),
      "bar": Json::number(42.0),
      "unlisted": Json::string("drop-me"),
    },
  }
  let validated = provider.validate_authorization(request).unwrap()
  assert_eq(validated.extra.get("foo"), Some(Json::string("one")))
  assert_eq(validated.extra.get("bar"), Some(Json::number(42.0)))
  assert_eq(validated.extra.get("unlisted"), None)
  assert_eq(validated.extra.length(), 2)
}

///|
test "extraParams travel to the pending interaction" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    extra_params=["custom"],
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
      "s58-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let request = {
    ..valid_request(),
    extra: { "custom": Json::string("value"), "ignored": Json::string("x") },
  }
  let id = engine.begin(request, "browser").unwrap()
  let details = engine.interaction_details(id, "browser").unwrap()
  assert_eq(details.extra.get("custom"), Some(Json::string("value")))
  assert_eq(details.extra.get("ignored"), None)
  assert_eq(details.extra.length(), 1)
}
