///|
test "cookie host rejects unsigned or tampered managed values" {
  let config = @oidc.Cookies::default().with_keys(["key"])
  let sig = config.signature("_session", "abc").unwrap()
  assert_eq(
    verified_cookies("_session=abc; _session.sig=" + sig, config).get(
      "_session",
    ),
    Some("abc"),
  )
  assert_true(verified_cookies("_session=abc", config).get("_session") is None)
  assert_true(
    verified_cookies("_session=changed; _session.sig=" + sig, config).get(
      "_session",
    )
    is None,
  )
  assert_eq(
    verified_cookies("other=value; _session=abc", config).get("other"),
    Some("value"),
  )
}

///|
test "cookie host emits and clears the signature with the same attributes" {
  let config = @oidc.load_config(
      "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"cookies\":{\"keys\":[\"key\"],\"long\":{\"domain\":\"example.com\",\"path\":\"/app\",\"secure\":true,\"sameSite\":\"strict\"}}}",
      None,
    )
    .unwrap()
    .provider()
    .cookies()
  let issued = signed_response_cookies(
    config, "_session=abc; Path=/; Max-Age=3600",
  )
  assert_eq(issued.length(), 2)
  assert_eq(issued[0].path, Some("/app"))
  assert_eq(issued[1].path, issued[0].path)
  assert_eq(issued[1].domain, issued[0].domain)
  assert_eq(issued[1].max_age, Some(3600L))
  assert_true(issued[0].secure && issued[1].secure)
  assert_true(issued[1].extensions.contains("SameSite=Strict"))
  assert_eq(config.verify("_session", "abc", issued[1].value), Some(0))
  let expired = signed_response_cookies(config, "_session=; Path=/; Max-Age=0")
  assert_eq(expired.length(), 2)
  assert_eq(expired[1].value, "")
  assert_eq(expired[1].max_age, Some(0L))
}
