///|
/// S28: SD-JWT key binding. The issuer binds a credential to the key the wallet
/// proved with (`cnf.jwk`); the holder then proves the same key over exactly the
/// presentation it is making, with a binding JWT that covers the verifier's nonce.

///|
/// A key binding JWT signed by the holder key, with the holder's public JWK inline.
fn key_binding_jwt(
  holder : KeyRecord,
  over : String,
  audience : String,
  nonce : String,
  issued : Int64,
) -> String raise {
  let header : Json = {
    "alg": "RS256",
    "typ": "kb+jwt",
    "jwk": { "kty": "RSA", "kid": holder.kid, "n": holder.n, "e": holder.e },
  }
  let claims : Json = {
    "sd_hash": sd_hash(over),
    "aud": audience,
    "nonce": nonce,
    "iat": Json::number(issued.to_double()),
  }
  let encoded_header = @base64.encode(
    @utf8.encode(header.stringify()),
    padding=false,
    url_safe=true,
  )
  let encoded_claims = @base64.encode(
    @utf8.encode(claims.stringify()),
    padding=false,
    url_safe=true,
  )
  let input = encoded_header + "." + encoded_claims
  let key = holder.private_key()
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
/// An engine whose credentials are real compact JWS documents, signed by a key this
/// file owns. `sign` returning JSON text (as most engines here do) would hand out a
/// credential no relying party can verify, and a presentation is only meaningful
/// once the issuer JWT is a JWS.
fn sd_jwt_engine(now : Ref[Int64]) -> (AuthorizationServer, KeyRecord) raise {
  let count = Ref(0)
  let issuer_key = generate_key("sd-issuer", 1000L)
  let signing = issuer_key.private_key()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    credentials=[
      {
        id: "identity",
        vct: "https://id.example.com/credential/identity",
        scope: "openid",
        claims: ["profile"],
        selective: ["name"],
        doc_type: "",
      },
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s28-id-" + count.val.to_string()
    },
    sign=claims => {
      let header : Json = {
        "alg": "RS256",
        "typ": "JWT",
        "kid": issuer_key.kid,
      }
      let encoded_header = @base64.encode(
        @utf8.encode(header.stringify()),
        padding=false,
        url_safe=true,
      )
      let encoded_claims = @base64.encode(
        @utf8.encode(claims.stringify()),
        padding=false,
        url_safe=true,
      )
      let input = encoded_header + "." + encoded_claims
      input +
      "." +
      @base64.encode(
        signing.sign(@utf8.encode(input)),
        padding=false,
        url_safe=true,
      )
    },
  )
  (engine, issuer_key)
}

///|
/// The verifier's issuer-signature check, built from the issuer's published key:
/// exactly the callback `verify_sd_jwt_presentation` asks its caller for, so the
/// real signature path is exercised rather than assumed.
fn issuer_verifier(record : KeyRecord) -> (String) -> Bool {
  let jwk : Map[String, Json] = {
    "kty": Json::string("RSA"),
    "n": Json::string(record.n),
    "e": Json::string(record.e),
  }
  jwt => {
    let parts = jwt.split(".").collect()
    if parts.length() != 3 {
      return false
    }
    let input = parts[0].to_owned() + "." + parts[1].to_owned()
    let signature = decode_dpop_part(parts[2]) catch { _ => return false }
    ignore(
      verify_dpop_signature(jwk, "RS256", @utf8.encode(input), signature) catch {
        _ => return false
      },
    )
    true
  }
}

///|
/// Issue a selectively disclosable credential bound to `holder`.
fn bound_credential(
  engine : AuthorizationServer,
  holder : KeyRecord,
) -> String raise {
  let (_, access, nonce) = vci_start(engine)
  let response = engine
    .issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(holder, nonce, "https://id.example.com"),
      },
    })
    .unwrap()
  match response {
    { "credential": String(credential), .. } => credential
    _ => fail("expected a credential")
  }
}

///|
fn presentation_count(credential : String) -> Int32 {
  credential.split("~").collect().length()
}

///|
test "the credential is bound to the key that proved possession" {
  let (engine, _) = sd_jwt_engine(Ref(1000L))
  let holder = generate_key("holder-1", 1000L)
  let credential = bound_credential(engine, holder)
  // The credential is a signed JWS, so its payload is the middle segment.
  let signed = credential.split("~").collect()[0].to_owned()
  let payload = match sd_jwt_payload(signed) {
    Ok(payload) => payload
    Err(error) => fail(error)
  }
  let bound_n = match payload {
    {
      "cnf": { "jwk": { "kty": String("RSA"), "n": String(value), .. }, .. },
      ..
    } => value
    _ => fail("expected a cnf binding")
  }
  assert_eq(bound_n, holder.n)
}

///|
test "a key-bound presentation verifies against its own nonce" {
  let (engine, issuer) = sd_jwt_engine(Ref(1000L))
  let holder = generate_key("holder-2", 1000L)
  let credential = bound_credential(engine, holder)
  // The issued credential is `<jwt>~<disclosure>~`, so it is already the prefix a
  // binding JWT hashes over.
  let binding = key_binding_jwt(
    holder, credential, "https://rp.example", "nonce-1", 1000L,
  )
  let presentation = credential + binding
  let outcome = verify_sd_jwt_presentation(
    presentation,
    "https://rp.example",
    "nonce-1",
    1000L,
    verify_issuer=issuer_verifier(issuer),
  )
  let verified = match outcome {
    Ok(payload) => payload
    Err(error) => fail("the presentation was refused: " + error)
  }
  assert_true(verified is { "sub": String("demo-user"), .. })
  assert_true(verified is { "_sd": Array(_), .. })
}

///|
test "a presentation is refused when anything does not line up" {
  let (engine, issuer) = sd_jwt_engine(Ref(1000L))
  let holder = generate_key("holder-3", 1000L)
  let credential = bound_credential(engine, holder)
  let binding = key_binding_jwt(
    holder, credential, "https://rp.example", "nonce-1", 1000L,
  )
  // The verifier's nonce is what the holder must answer.
  assert_true(
    verify_sd_jwt_presentation(
      credential + binding,
      "https://rp.example",
      "nonce-2",
      1000L,
      verify_issuer=issuer_verifier(issuer),
    )
    is Err(_),
  )
  // So is its audience.
  assert_true(
    verify_sd_jwt_presentation(
      credential + binding,
      "https://other.example",
      "nonce-1",
      1000L,
      verify_issuer=issuer_verifier(issuer),
    )
    is Err(_),
  )
  // A presentation without a binding JWT is not a presentation.
  assert_true(
    verify_sd_jwt_presentation(
      credential,
      "https://rp.example",
      "nonce-1",
      1000L,
      verify_issuer=issuer_verifier(issuer),
    )
    is Err(_),
  )
  // A binding made by a different key does not match `cnf`.
  let other = generate_key("holder-4", 1000L)
  let foreign = key_binding_jwt(
    other, credential, "https://rp.example", "nonce-1", 1000L,
  )
  assert_true(
    verify_sd_jwt_presentation(
      credential + foreign,
      "https://rp.example",
      "nonce-1",
      1000L,
      verify_issuer=issuer_verifier(issuer),
    )
    is Err(_),
  )
  // A disclosure nobody issued breaks the digest check: replace the real
  // disclosure with one for a value the issuer never hashed.
  let parts = credential.split("~").collect()
  assert_eq(presentation_count(credential), 3)
  let forged : Json = [
    Json::string("forged-salt"),
    Json::string("name"),
    Json::string("Mallory"),
  ]
  let forged_disclosure = @base64.encode(
    @utf8.encode(forged.stringify()),
    padding=false,
    url_safe=true,
  )
  let tampered = parts[0].to_owned() + "~" + forged_disclosure + "~"
  let tampered_binding = key_binding_jwt(
    holder, tampered, "https://rp.example", "nonce-1", 1000L,
  )
  assert_true(
    verify_sd_jwt_presentation(
      tampered + tampered_binding,
      "https://rp.example",
      "nonce-1",
      1000L,
      verify_issuer=issuer_verifier(issuer),
    )
    is Err(_),
  )
  // An issuer signature the caller does not accept stops it before any of that.
  assert_true(
    verify_sd_jwt_presentation(
      credential + binding,
      "https://rp.example",
      "nonce-1",
      1000L,
      verify_issuer=_ => false,
    )
    is Err(_),
  )
}
