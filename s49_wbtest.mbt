///|
/// S49: upstream `configuration.enableHttpPostMethods` and its SameSite=None
/// cookie requirement.

///|
fn s49_config(extra : String) -> String {
  "{\"issuer\":\"https://id.example.com\",\"clients\":[{\"client_id\":\"web\",\"token_endpoint_auth_method\":\"none\",\"redirect_uris\":[\"http://127.0.0.1:8080/callback\"],\"scopes\":[\"openid\"]}],\"users\":[]" +
  extra +
  "}"
}

///|
test "enableHttpPostMethods stays off by default and requires SameSite none" {
  assert_false(
    load_config(s49_config(""), None)
    .unwrap()
    .provider()
    .enable_http_post_methods(),
  )
  // Upstream configuration.js#checkPostMethods: the flag without SameSite=None
  // is a configuration error, not a silently downgraded cookie.
  match load_config(s49_config(",\"enable_http_post_methods\":true"), None) {
    Err(InvalidConfig(message)) =>
      assert_true(
        message.contains(
          "HTTP POST Method support requires that cookies.long.sameSite is set to none",
        ),
      )
    _ =>
      fail(
        "expected InvalidConfig for enable_http_post_methods without SameSite none",
      )
  }
  // Only the long (session) cookie matters.
  assert_true(
    load_config(
      s49_config(
        ",\"enable_http_post_methods\":true,\"cookies\":{\"short\":{\"sameSite\":\"None\"}}",
      ),
      None,
    )
    is Err(_),
  )
  let configured = load_config(
      s49_config(
        ",\"enable_http_post_methods\":true,\"cookies\":{\"long\":{\"sameSite\":\"None\"}}",
      ),
      None,
    )
    .unwrap()
    .provider()
  assert_true(configured.enable_http_post_methods())
  assert_eq(configured.cookies().long().same_site(), "none")
  // The key has to be a boolean.
  assert_true(
    load_config(s49_config(",\"enable_http_post_methods\":\"yes\""), None)
    is Err(_),
  )
}
