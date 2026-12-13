///|
/// S31: OID4VCI `credential_offer_uri` (OID4VCI §4.1.2). Instead of handing the
/// wallet an offer inline, the issuer stores it under an unguessable id and returns a
/// URI; dereferencing that URI once yields the offer, and the pre-authorized code it
/// carries works exactly as an inline offer's would.

///|
/// The id at the end of an offer URI.
fn offer_uri_id(uri : String) -> String {
  let parts = uri.split("/").collect()
  parts[parts.length() - 1].to_owned()
}

///|
test "a credential offer travels as a URI and is read once" {
  let now = Ref(1000L)
  let engine = vci_engine(now)
  let uri = engine.credential_offer_uri("identity", "demo-user").unwrap()
  assert_true(uri.has_prefix("https://id.example.com/credential_offer/"))
  let id = offer_uri_id(uri)
  assert_false(id.is_empty())
  // The URI hands back the same document an inline offer would have been.
  let offer = engine.credential_offer_at(id).unwrap()
  let grants = match offer {
    { "grants": Object(grants), "credential_configuration_ids": Array(ids), .. } => {
      assert_true(ids is [String("identity")])
      grants
    }
    _ => fail("expected a credential offer")
  }
  let code = match grants.get(grant_type_pre_authorized_code) {
    Some({ "pre-authorized_code": String(code), .. }) => code
    _ => fail("expected a pre-authorized code")
  }
  // And that code buys the credential.
  let tokens = engine.pre_authorized_code_token(code, "demo-web").unwrap()
  guard tokens
    is { "access_token": String(access), "c_nonce": String(nonce), .. } else {
    fail("expected a token and a nonce")
  }
  let record = generate_key("offer-key", 1000L)
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(record, nonce, "https://id.example.com"),
      },
    })
    is Ok(_),
  )
  // Reading the same URI again finds nothing: the record is dropped on first read.
  assert_true(
    engine.credential_offer_at(id) is Err({ error: "invalid_request", .. }),
  )
}

///|
test "a credential offer URI expires and cannot be guessed" {
  let now = Ref(1000L)
  let engine = vci_engine(now)
  let uri = engine.credential_offer_uri("identity", "demo-user").unwrap()
  let id = offer_uri_id(uri)
  // An id nobody handed out, and a document type this deployment does not issue,
  // are both refused before anything is stored.
  assert_true(
    engine.credential_offer_at("not-an-offer")
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.credential_offer_uri("passport", "demo-user")
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.credential_offer_uri("identity", "nobody")
    is Err({ error: "invalid_request", .. }),
  )
  // A URI that sat unused past its lifetime is dead.
  now.val += credential_offer_uri_lifetime + 1L
  let expired = match engine.credential_offer_at(id) {
    Ok(_) => ""
    Err(error) => error.error
  }
  assert_eq(expired, "invalid_request")
  assert_true(
    engine.credential_offer_at(id) is Err({ error: "invalid_request", .. }),
  )
}
