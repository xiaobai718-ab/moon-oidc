///|
test "account store authenticates with PBKDF2 records only" {
  let salt = b"0123456789abcdef"
  let store = AccountStore::new([
    {
      subject: "u-alice",
      username: "alice",
      password_hash: hash_password("alice-secret", salt, iterations=10_000),
      name: Some("Alice"),
      email: Some("alice@example.test"),
      email_verified: true,
    },
  ]).unwrap()
  assert_true(
    store.authenticate("alice", "alice-secret") is Some(account) &&
    account.subject == "u-alice",
  )
  assert_true(store.authenticate("alice", "alice-secret ") is None)
  assert_true(store.authenticate("alice", "") is None)
  assert_true(store.authenticate("mallory", "alice-secret") is None)
  // A record using a fast hash or plaintext never authenticates.
  let plaintext = AccountStore::new([
    { ..store.account("u-alice").unwrap(), password_hash: "alice-secret", },
  ]).unwrap()
  assert_true(plaintext.authenticate("alice", "alice-secret") is None)
}

///|
test "duplicate identities are refused rather than shadowed" {
  let record = {
    subject: "u-1",
    username: "alice",
    password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA",
    name: None,
    email: None,
    email_verified: false,
  }
  assert_true(AccountStore::new([record, record]) is Err(InvalidAccount(_)))
  assert_true(
    AccountStore::new([record, { ..record, username: "bob", }])
    is Err(InvalidAccount(_)),
  )
  assert_true(
    AccountStore::new([record, { ..record, subject: "u-2", }])
    is Err(InvalidAccount(_)),
  )
  assert_true(
    AccountStore::new([{ ..record, password_hash: "", }])
    is Err(InvalidAccount(_)),
  )
}

///|
test "profile claims follow the granted scopes of that user" {
  let store = AccountStore::new([
    {
      subject: "u-alice",
      username: "alice",
      password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA",
      name: Some("Alice"),
      email: Some("alice@example.test"),
      email_verified: true,
    },
    {
      subject: "u-bob",
      username: "bob",
      password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA",
      name: Some("Bob"),
      email: Some("bob@example.test"),
      email_verified: false,
    },
  ]).unwrap()
  let openid_only = store.claims("u-alice", ["openid"]).unwrap()
  assert_eq(openid_only.length(), 1)
  assert_eq(openid_only["sub"], Json::string("u-alice"))
  let with_profile = store.claims("u-alice", ["openid", "profile"]).unwrap()
  assert_eq(with_profile["name"], Json::string("Alice"))
  assert_true(!with_profile.contains("email"))
  let bob = store.claims("u-bob", ["openid", "profile", "email"]).unwrap()
  assert_eq(bob["sub"], Json::string("u-bob"))
  assert_eq(bob["name"], Json::string("Bob"))
  assert_eq(bob["email"], Json::string("bob@example.test"))
  assert_eq(bob["email_verified"], Json::boolean(false))
  // Unknown subjects never fall back to another user's profile.
  assert_true(store.claims("u-unknown", ["openid", "profile"]) is None)
}

///|
test "accounts without profile data omit those claims" {
  let store = AccountStore::new([
    {
      subject: "u-min",
      username: "min",
      password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA",
      name: None,
      email: None,
      email_verified: true,
    },
  ]).unwrap()
  let claims = store.claims("u-min", ["openid", "profile", "email"]).unwrap()
  assert_eq(claims.length(), 1)
  assert_true(claims.contains("sub"))
}
