///|
test "signed cookies match the Node Keygrip HMAC-SHA1 profile and rotate keys" {
  let old = Cookies::default().with_keys(["old-key"])
  let signature = old.signature("_session", "abc").unwrap()
  // Independently calculated with node:crypto createHmac('sha1', 'old-key').
  assert_eq(signature, "-nlrPMZcyaxXL7zTaOE2LOxf3tI")
  let keys = ["new-key", "old-key"]
  let rotated = Cookies::default().with_keys(keys)
  keys.clear()
  assert_eq(rotated.verify("_session", "abc", signature), Some(1))
  assert_eq(
    rotated.signature("_session", "abc"),
    Some("ze9CeeRPCK950399sd-BAsQb14w"),
  )
  assert_true(rotated.verify("_session", "tampered", signature) is None)
  assert_true(rotated.verify("_interaction", "abc", signature) is None)
  assert_true(Cookies::default().signature("_session", "abc") is None)
  assert_true(rotated.signature("unmanaged-cookie", "abc") is None)
}

///|
test "cookie configuration retains signing and scope attributes" {
  let config = load_config(
    s48_config(
      "{\"keys\":[\"new-key\",\"old-key\"],\"long\":{\"domain\":\"example.com\",\"path\":\"/auth\",\"secure\":true},\"short\":{\"signed\":false}}",
    ),
    None,
  ).unwrap()
  let cookies = config.provider().cookies()
  assert_eq(cookies.long().domain(), Some("example.com"))
  assert_eq(cookies.long().path(), Some("/auth"))
  assert_eq(cookies.long().secure(), Some(true))
  assert_true(cookies.signs("_session"))
  assert_false(cookies.signs("_interaction_resume"))
  assert_true(
    load_config(
      s48_config("{\"long\":{\"domain\":\"example.com; injected=yes\"}}"),
      None,
    )
    is Err(_),
  )
}
