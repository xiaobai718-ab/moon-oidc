///|
fn sample_config(issuer : String?) -> String {
  let issuer_line = match issuer {
    Some(issuer) => "\"issuer\": \"" + issuer + "\","
    None => ""
  }
  let body =
    #|"allow_loopback_http": true,
    #|"clients": [
    #|  {"client_id": "web", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid", "profile", "email"]},
    #|  {"client_id": "app", "redirect_uris": ["http://127.0.0.1:8081/callback"], "scopes": ["openid", "profile"]}
    #|],
    #|"users": [
    #|  {"sub": "u-1", "username": "alice", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "name": "Alice", "email": "alice@example.test", "email_verified": true},
    #|  {"sub": "u-2", "username": "bob", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
    #|]
    #|}
  "{\n" + issuer_line + body
}

///|
test "configuration file yields clients and accounts" {
  let config = load_config(sample_config(Some("https://id.example.com")), None).unwrap()
  assert_eq(config.provider().issuer(), "https://id.example.com")
  assert_eq(config.provider().client_ids(), ["app", "web"])
  assert_eq(config.accounts().length(), 2)
  // Optional profile fields stay absent rather than being invented.
  let bob = config.accounts().account("u-2").unwrap()
  assert_eq(bob.name, None)
  assert_eq(bob.email, None)
  assert_false(bob.email_verified)
}

///|
test "issuer override replaces an absent or configured issuer" {
  let derived = load_config(sample_config(None), Some("http://127.0.0.1:4123")).unwrap()
  assert_eq(derived.provider().issuer(), "http://127.0.0.1:4123")
  let overridden = load_config(
    sample_config(Some("https://id.example.com")),
    Some("http://127.0.0.1:4123"),
  ).unwrap()
  assert_eq(overridden.provider().issuer(), "http://127.0.0.1:4123")
  assert_true(load_config(sample_config(None), None) is Err(InvalidConfig(_)))
}

///|
test "malformed configuration is reported instead of half applied" {
  assert_true(load_config("not json", None) is Err(InvalidConfig(_)))
  assert_true(load_config("[]", None) is Err(InvalidConfig(_)))
  assert_true(
    load_config("{\"clients\": [], \"users\": []}", None)
    is Err(InvalidConfig(_)),
  )
  // Missing required client field.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [{\"client_id\": \"web\"}], \"users\": []}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
  // Wrong JSON type for a client field.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [{\"client_id\": \"web\", \"redirect_uris\": \"x\", \"scopes\": [\"openid\"]}], \"users\": []}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
  // Wrong type for users.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": {}}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "registration and account conflicts come from the shared validators" {
  let duplicate_clients =
    #|{"issuer": "https://id.example.com",
    #| "clients": [
    #|   {"client_id": "web", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid"]},
    #|   {"client_id": "web", "redirect_uris": ["http://127.0.0.1:8081/callback"], "scopes": ["openid"]}],
    #| "users": []}
  assert_true(
    load_config(duplicate_clients, None) is Err(DuplicateClient("web")),
  )
  let duplicate_users =
    #|{"issuer": "https://id.example.com",
    #| "clients": [],
    #| "users": [
    #|   {"sub": "u-1", "username": "alice", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"},
    #|   {"sub": "u-1", "username": "bob", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"}]}
  assert_true(load_config(duplicate_users, None) is Err(InvalidAccount(_)))
  // An insecure issuer is still refused by the provider validator.
  assert_true(
    load_config(
      "{\"issuer\": \"http://example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    is Err(InvalidIssuer),
  )
}
