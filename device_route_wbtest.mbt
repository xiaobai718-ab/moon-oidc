///|
test "device verification links follow the configured verification route" {
  let original = test_engine(Ref(1000L))
  let routes = Routes::new(code_verification=Some("/verify-device")).unwrap()
  let provider = { ..original.provider, routes, }
  let engine = { ..original, provider, }
  let response = engine.device_authorize("demo-web", Some("openid")).unwrap()
  guard response
    is {
      "user_code": String(code),
      "verification_uri": String(uri),
      "verification_uri_complete": String(complete),
      ..
    } else {
    fail("expected device authorization links")
  }
  assert_eq(uri, provider.issuer() + "/verify-device")
  assert_eq(complete, uri + "?user_code=" + form_encode(code))
}
