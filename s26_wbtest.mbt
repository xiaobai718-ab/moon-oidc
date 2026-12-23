///|
/// S26: OID4VCI, the pre-authorized code flow. A host offers a credential, the
/// wallet trades the code for a token with a `c_nonce`, and the credential endpoint
/// issues a JWT-VC once the wallet proves possession of a key with that nonce.

///|
fn vci_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    credentials=[
      {
        id: "identity",
        vct: "https://id.example.com/credential/identity",
        scope: "openid",
        claims: ["profile"],
        selective: [],
        doc_type: "",
      },
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s26-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// A wallet's proof of possession: an inline-JWK JWS with the issuer as audience
/// and the `c_nonce` the token endpoint handed out.
fn vci_proof(
  record : KeyRecord,
  nonce : String,
  audience : String,
) -> String raise {
  let jwk : Json = {
    "kty": "RSA",
    "kid": record.kid,
    "n": record.n,
    "e": record.e,
  }
  let header : Json = {
    "alg": "RS256",
    "typ": "openid4vci-proof+jwt",
    "jwk": jwk,
  }
  let claims : Json = { "aud": audience, "nonce": nonce, "iat": 1000 }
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
  let key = record.private_key()
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
/// Run the offer and the token exchange; returns the code, the access token and the
/// nonce.
fn vci_start(engine : AuthorizationServer) -> (String, String, String) raise {
  let offer = engine.credential_offer("identity", "demo-user").unwrap()
  let code = match offer {
    { "grants": Object(grants), .. } =>
      match grants.get(grant_type_pre_authorized_code) {
        Some(grant) =>
          match grant {
            { "pre-authorized_code": String(value), .. } => value
            _ => fail("the offer carries no pre-authorized_code")
          }
        None => fail("the offer carries no pre-authorized code grant")
      }
    _ => fail("the offer is not an object")
  }
  let tokens = engine.pre_authorized_code_token(code, "demo-web").unwrap()
  match tokens {
    { "access_token": String(access), "c_nonce": String(nonce), .. } =>
      (code, access, nonce)
    _ => fail("the token response carries no access token and nonce")
  }
}

///|
/// A credential request body.
fn credential_request(nonce : String, configuration : String) -> Json {
  {
    "credential_configuration_id": configuration,
    "proof": { "proof_type": "jwt", "jwt": nonce },
  }
}

///|
test "a pre-authorized code buys a JWT-VC once the wallet proves its key" {
  let engine = vci_engine(Ref(1000L))
  let record = generate_key("vci-key", 1000L)
  let (_, access, nonce) = vci_start(engine)
  let proof = vci_proof(record, nonce, "https://id.example.com")
  let body : Json = {
    "credential_configuration_id": "identity",
    "proof": { "proof_type": "jwt", "jwt": proof },
  }
  let response = engine.issue_credential(access, body).unwrap()
  guard response
    is {
      "format": String(format),
      "credential": String(credential),
      "c_nonce": String(next_nonce),
      ..
    } else {
    fail("expected a credential document")
  }
  assert_eq(format, credential_format_jwt_vc)
  assert_true(next_nonce != nonce)
  let document = @json.parse(credential)
  let issuer_of = match document {
    { "iss": String(value), .. } => value
    _ => ""
  }
  let subject_of = match document {
    { "sub": String(value), .. } => value
    _ => ""
  }
  let credential_subject = match document {
    { "vc": { "credentialSubject": { "id": String(value), .. }, .. }, .. } =>
      value
    _ => ""
  }
  let first_type = match document {
    { "vc": { "type": [String(first), ..], .. }, .. } => first
    _ => ""
  }
  let second_type = match document {
    { "vc": { "type": [_, String(second), ..], .. }, .. } => second
    _ => ""
  }
  assert_eq(issuer_of, "https://id.example.com")
  assert_eq(subject_of, "demo-user")
  assert_eq(credential_subject, "demo-user")
  assert_eq(first_type, "VerifiableCredential")
  assert_eq(second_type, "https://id.example.com/credential/identity")
  // The nonce it just handed back buys the next credential.
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(record, next_nonce, "https://id.example.com"),
      },
    })
    is Ok(_),
  )
}

///|
test "a proof is bound to the issuer and to one nonce" {
  let engine = vci_engine(Ref(1000L))
  let record = generate_key("vci-key-2", 1000L)
  let (_, access, nonce) = vci_start(engine)
  // Wrong audience.
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(record, nonce, "https://other.example"),
      },
    })
    is Err({ error: "invalid_proof", .. }),
  )
  // Unknown nonce.
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(record, "not-a-nonce", "https://id.example.com"),
      },
    })
    is Err({ error: "invalid_proof", .. }),
  )
  // A proof is required at all.
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
    })
    is Err({ error: "invalid_proof", .. }),
  )
  assert_true(
    engine.issue_credential(
      access,
      credential_request(
        vci_proof(record, nonce, "https://id.example.com"),
        "identity",
      ),
    )
    is Ok(_),
  )
  // The nonce was spent by the successful request.
  assert_true(
    engine.issue_credential(
      access,
      credential_request(
        vci_proof(record, nonce, "https://id.example.com"),
        "identity",
      ),
    )
    is Err({ error: "invalid_proof", .. }),
  )
}

///|
test "a pre-authorized code is single use and expires" {
  let now = Ref(1000L)
  let engine = vci_engine(now)
  let (code, _, _) = vci_start(engine)
  // The code was spent by the exchange.
  assert_true(
    engine.pre_authorized_code_token(code, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
  // An unused code still expires.
  let offer = engine
    .credential_offer("identity", "demo-user", expires=10L)
    .unwrap()
  let fresh = match offer {
    { "grants": Object(grants), .. } =>
      match grants.get(grant_type_pre_authorized_code) {
        Some({ "pre-authorized_code": String(value), .. }) => value
        _ => fail("no code")
      }
    _ => fail("bad offer")
  }
  now.val += 11L
  assert_true(
    engine.pre_authorized_code_token(fresh, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "an unknown credential configuration is refused" {
  let engine = vci_engine(Ref(1000L))
  assert_true(
    engine.credential_offer("passport", "demo-user")
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.credential_offer("identity", "nobody")
    is Err({ error: "invalid_request", .. }),
  )
  let (_, access, nonce) = vci_start(engine)
  let record = generate_key("vci-key-3", 1000L)
  assert_true(
    engine.issue_credential(
      access,
      credential_request(
        vci_proof(record, nonce, "https://id.example.com"),
        "passport",
      ),
    )
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.issue_credential(access, credential_request("", "identity"))
    is Err({ error: "invalid_proof", .. }),
  )
}

///|
/// An engine whose credential puts `name` behind selective disclosure.
fn selective_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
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
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s26sd-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "a selective claim leaves the credential as a digest" {
  let engine = selective_engine(Ref(1000L))
  let record = generate_key("sd-key", 1000L)
  let (_, access, nonce) = vci_start(engine)
  let body : Json = {
    "credential_configuration_id": "identity",
    "proof": {
      "proof_type": "jwt",
      "jwt": vci_proof(record, nonce, "https://id.example.com"),
    },
  }
  let response = engine.issue_credential(access, body).unwrap()
  guard response
    is { "format": String(format), "credential": String(credential), .. } else {
    fail("expected a credential document")
  }
  assert_eq(format, credential_format_sd_jwt)
  // `<issuer-jwt>~<disclosure>~`: the disclosure travels beside the credential.
  let parts = credential.split("~").collect()
  assert_eq(parts.length(), 3)
  let payload = @json.parse(parts[0].to_owned())
  assert_true(payload is { "_sd_alg": String("sha-256"), .. })
  // The claim itself is gone from the credential and only its digest remains.
  let subject = match payload {
    { "vc": { "credentialSubject": Object(subject), .. }, .. } => subject
    _ => fail("expected a credential subject")
  }
  assert_false(subject.contains("name"))
  assert_true(subject.contains("id"))
  let digests = match payload {
    { "_sd": Array(items), .. } => items
    _ => fail("expected a digest list")
  }
  assert_eq(digests.length(), 1)
  // The digest is over the encoded disclosure string, so anyone holding the
  // disclosure can check it against the credential.
  let recomputed = @base64.encode(
    @sha2.hash(@utf8.encode(parts[1]), kind=Sha256),
    padding=false,
    url_safe=true,
  )
  let carried = match digests[0] {
    String(value) => value
    _ => fail("expected a digest string")
  }
  assert_eq(carried, recomputed)
  // The disclosure decodes to the claim and the value the account holds.
  let disclosure_bytes = decode_key_part(parts[1])
  let disclosure = @json.parse(@utf8.decode(disclosure_bytes))
  let named = match disclosure {
    [String(salt), String(name), String(value)] => {
      assert_true(!salt.is_empty())
      (name, value)
    }
    _ => fail("the disclosure is not [salt, name, value]")
  }
  assert_eq(named.0, "name")
  assert_eq(named.1, "Alice (test)")
}

///|
test "a credential without selective claims stays a plain JWT-VC" {
  let engine = vci_engine(Ref(1000L))
  let record = generate_key("sd-key-2", 1000L)
  let (_, access, nonce) = vci_start(engine)
  let response = engine
    .issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(record, nonce, "https://id.example.com"),
      },
    })
    .unwrap()
  guard response
    is { "format": String(format), "credential": String(credential), .. } else {
    fail("expected a credential document")
  }
  assert_eq(format, credential_format_jwt_vc)
  assert_false(credential.contains("~"))
}
