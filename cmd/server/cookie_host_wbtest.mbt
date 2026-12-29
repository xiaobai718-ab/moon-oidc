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

///|
test "interaction cookies use distinct paths and resume forces host-only HttpOnly attributes" {
  let provider = @oidc.load_config(
      "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"cookies\":{\"keys\":[\"key\"],\"short\":{\"domain\":\"example.com\",\"httpOnly\":false,\"sameSite\":false}}}",
      None,
    )
    .unwrap()
    .provider()
  let headers = interaction_cookie_headers(provider, "uid", "browser")
  let interaction = signed_response_cookies(provider.cookies(), headers[0])
  let continuation = signed_response_cookies(provider.cookies(), headers[1])
  assert_eq(interaction[0].path, Some("/interaction/uid"))
  assert_eq(continuation[0].path, Some("/auth/uid"))
  assert_eq(interaction[0].domain, Some("example.com"))
  assert_eq(continuation[0].domain, None)
  assert_true(!interaction[0].http_only && continuation[0].http_only)
  assert_eq(continuation[0].extensions, [])
  assert_eq(
    interaction_browser(
      { "_interaction": "uid:browser" },
      "_interaction",
      "uid",
    ),
    "browser",
  )
  let mismatch = try {
    interaction_browser(
      { "_interaction": "other:browser" },
      "_interaction",
      "uid",
    )
    |> ignore
    false
  } catch {
    _ => true
  }
  assert_true(mismatch)
}

///|
test "cookie maxAge uses milliseconds and boolean sameSite true selects Strict" {
  let provider = @oidc.load_config(
      "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"cookies\":{\"long\":{\"maxAge\":15000,\"sameSite\":true}}}",
      None,
    )
    .unwrap()
    .provider()
  let cookies = signed_response_cookies(
    provider.cookies(),
    "_session=value; Max-Age=3600",
  )
  assert_eq(cookies[0].max_age, Some(15L))
  assert_true(cookies[0].extensions.contains("SameSite=Strict"))
}
