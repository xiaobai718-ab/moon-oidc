///|
fn unb64_key(text : String) -> Bytes raise {
  let sb = StringBuilder()
  sb.write_string(text)
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true)
}

///|
test "a persisted key regenerates identically and signs with its published JWK" {
  let record = generate_key("k-test", 1000L) catch {
    _ => fail("key generation failed")
  }
  let key = record.private_key() catch { _ => fail("key restore failed") }
  let signature = key.sign(b"moon-oidc-restart-check")
  let public = @rsa.PublicKey::new(
    unb64_key(record.n) catch {
      _ => fail("modulus is not base64url")
    },
    unb64_key(record.e) catch {
      _ => fail("exponent is not base64url")
    },
    digest=Sha256,
    scheme=Pkcs1,
  ) catch {
    _ => fail("published key is not usable")
  }
  assert_true(public.verify(b"moon-oidc-restart-check", signature))
  // The JWKS carries the same kid and public numbers, and no secret.
  let jwks = jwks_for([record], 1000L)
  guard jwks is { "keys": [Object(jwk), ..], .. } else {
    fail("expected one key")
  }
  assert_eq(jwk["kid"], Json::string("k-test"))
  assert_eq(jwk["n"], Json::string(record.n))
  assert_true(!jwk.contains("seed"))
  assert_true(!jwk.contains("d"))
}

///|
fn fake_key(kid : String, created : Int64, retired : Int64?) -> KeyRecord {
  {
    kid,
    seed: "c2VlZA",
    n: "bi1mYWtl",
    e: "ZQ",
    created_at: created,
    retired_at: retired,
  }
}

///|
test "rotation keeps old keys published for the overlap window only" {
  let now = 10_000L
  let keys = retire_active([fake_key("k-old", 1000L, None)], now)
  let keys = [..keys, fake_key("k-new", now, None)]
  assert_true(active_key(keys) is Some(key) && key.kid == "k-new")
  let during = jwks_for(keys, now + 60L)
  guard during is { "keys": Array(published), .. } else {
    fail("expected jwks")
  }
  assert_eq(published.length(), 2)
  let after = jwks_for(keys, now + key_overlap_seconds + 1L)
  guard after is { "keys": Array(remaining), .. } else { fail("expected jwks") }
  assert_eq(remaining.length(), 1)
  guard remaining is [Object(jwk)] else { fail("expected one key") }
  assert_eq(jwk["kid"], Json::string("k-new"))
}

///|
test "key records round trip through JSON and reject duplicates" {
  let record = fake_key("k-1", 1000L, Some(2000L))
  let restored = keys_from_json(keys_to_json([record])).unwrap()
  assert_eq(restored.length(), 1)
  assert_eq(restored[0].kid, "k-1")
  assert_eq(restored[0].retired_at, Some(2000L))
  assert_true(keys_from_json({ "not": "a list" }) is Err(_))
  let duplicated = Json::array([record.to_json(), record.to_json()])
  assert_true(keys_from_json(duplicated) is Err(_))
  // A record missing its secret never loads as a usable key.
  assert_true(
    keys_from_json(
      Json::array([{ "kid": Json::string("k"), "n": Json::string("n") }]),
    )
    is Err(_),
  )
}
