///|
/// DPoP proof verification lives with the engine, so its tests live here too —
/// where the RSA key generator's entropy recorder is available for building a
/// PSS-keyed key.

///|
/// A JOSE JWT with an arbitrary header, signed by `key` with that key's own
/// padding: exactly what a DPoP proof is.
fn dpop_test_jwt(header : Json, claims : Json, key : @rsa.PrivateKey) -> String {
  let encoded_header = @base64.encode(
    @utf8.encode(header.stringify()),
    padding=false,
    url_safe=true,
  )
  let encoded_payload = @base64.encode(
    @utf8.encode(claims.stringify()),
    padding=false,
    url_safe=true,
  )
  let input = encoded_header + "." + encoded_payload
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
fn dpop_rsa_header(alg : String, key : @rsa.PrivateKey) -> Json {
  let public = key.public()
  let n = @base64.encode(public.modulus(), padding=false, url_safe=true)
  let e = @base64.encode(public.exponent(), padding=false, url_safe=true)
  { "typ": "dpop+jwt", "alg": alg, "jwk": { "kty": "RSA", "n": n, "e": e } }
}

///|
fn dpop_rsa_thumbprint(key : @rsa.PrivateKey) -> String {
  let public = key.public()
  let n = @base64.encode(public.modulus(), padding=false, url_safe=true)
  let e = @base64.encode(public.exponent(), padding=false, url_safe=true)
  // RFC 7638 sorts an RSA key's members as `e`, `kty`, `n`.
  let canonical = "{\"e\":\"" + e + "\",\"kty\":\"RSA\",\"n\":\"" + n + "\"}"
  @base64.encode(
    @sha2.hash(@utf8.encode(canonical), kind=Sha256),
    padding=false,
    url_safe=true,
  )
}

///|
test "a PS256 proof verifies against a PSS-keyed RSA key" {
  let key = @rsa.PrivateKey::generate(
    EntropyRecorder::{ log: [], },
    bits=2048,
    digest=Sha256,
    scheme=@rsa.Pss(salt=@rsa.Salt::Auto),
  ) catch {
    _ => fail("PSS key generation failed")
  }
  let claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "pss-proof",
  }
  let proof = dpop_test_jwt(dpop_rsa_header("PS256", key), claims, key)
  let jkt = verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  assert_eq(jkt, dpop_rsa_thumbprint(key))
  // The algorithm names the padding, not the key: the same signature under an
  // RS256 header must not verify.
  let rs_claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "pss-proof-2",
  }
  let mismatched = Ref(false)
  (verify_dpop_proof(
    dpop_test_jwt(dpop_rsa_header("RS256", key), rs_claims, key),
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    DpopInvalid(_) => mismatched.val = true
    _ => ()
  }
  assert_true(mismatched.val)
  // A key type the algorithm does not use is refused outright.
  let wrong_key = Ref(false)
  (verify_dpop_proof(
    dpop_test_jwt(
      {
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": { "kty": "RSA", "n": "AQAB", "e": "AQAB" },
      },
      rs_claims,
      key,
    ),
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    DpopInvalid(_) => wrong_key.val = true
    _ => ()
  }
  assert_true(wrong_key.val)
}

///|
test "a verified DPoP proof reports its replay entry once" {
  let key = @rsa.PrivateKey::generate(
    EntropyRecorder::{ log: [], },
    bits=2048,
    digest=Sha256,
    scheme=@rsa.Pss(salt=@rsa.Salt::Auto),
  ) catch {
    _ => fail("PSS key generation failed")
  }
  let claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "replay-event-proof",
  }
  let proof = dpop_test_jwt(dpop_rsa_header("PS256", key), claims, key)
  let replays : Map[String, Int64] = Map([])
  let recorded : Array[(String, String)] = []
  let jkt = verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
    on_replay=Some((jkt, jti) => recorded.push((jkt, jti))),
  )
  assert_eq(recorded.length(), 1)
  assert_eq(recorded[0].0, jkt)
  assert_eq(recorded[0].1, "replay-event-proof")
  // The same proof cannot be presented twice; the callback does not fire again.
  let replayed = Ref(false)
  (verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
    on_replay=Some((_, _) => recorded.push(("", ""))),
  )
  |> ignore) catch {
    DpopInvalid(_) => replayed.val = true
    _ => ()
  }
  assert_true(replayed.val)
  assert_eq(recorded.length(), 1)
}
