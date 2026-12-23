///|
/// S29: mdoc credentials (ISO/IEC 18013-5). The issuer hands the wallet a CBOR
/// document whose claims are salted, digested elements, signs the
/// `MobileSecurityObject` with its credential key and binds it to the key the
/// wallet proved at the credential endpoint.

///|
/// An engine that issues an mdoc credential, signed by a key of this file's own so
/// the verifier can check a real RS256 signature rather than a stub.
fn mdoc_engine(
  now : Ref[Int64],
  with_signer : Bool,
) -> (AuthorizationServer, KeyRecord, Provider) raise {
  let count = Ref(0)
  let issuer_key = generate_key("mdoc-issuer", 1000L)
  let signing = issuer_key.private_key()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    credentials=[
      {
        id: "identity",
        vct: "",
        scope: "openid",
        claims: ["profile"],
        selective: [],
        doc_type: "org.iso.18013.5.1.mDL",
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
      "s29-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    mdoc_sign=if with_signer {
      Some(bytes => signing.sign(bytes))
    } else {
      None
    },
  )
  (engine, issuer_key, provider)
}

///|
/// The verifier's issuer-signature check for mdoc, built from the issuer's published
/// key: it rebuilds the COSE Sig_structure the signature covers.
fn mdoc_issuer_verifier(record : KeyRecord) -> (Bytes, Bytes, Bytes) -> Bool {
  let jwk : Map[String, Json] = {
    "kty": Json::string("RSA"),
    "n": Json::string(record.n),
    "e": Json::string(record.e),
  }
  (header, payload, signature) => {
    let input = cose_signing_input(header, payload)
    ignore(
      verify_dpop_signature(jwk, "RS256", input[:], signature[:]) catch {
        _ => return false
      },
    )
    true
  }
}

///|
/// Issue the mdoc credential this engine is configured for.
fn mdoc_credential(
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
    _ => fail("expected a credential document")
  }
}

///|
/// An mdoc assembled from raw parts, so a test can present an element that is not
/// the one the MSO digested while still carrying a valid issuer signature.
fn mdoc_from_parts(
  signing : @rsa.PrivateKey,
  presented : Bytes,
  digested : Bytes,
) -> String {
  let value_digests : Map[String, Json] = Map([])
  ignore(value_digests)
  let mso = Cbor::text_map([
    ("docType", Cbor::Text("org.iso.18013.5.1.mDL")),
    ("version", Cbor::Text("1.0")),
    ("digestAlgorithm", Cbor::Text("SHA-256")),
    (
      "valueDigests",
      Cbor::text_map([
        (
          "org.iso.18013.5.1",
          Cbor::Map([
            (Cbor::Int(0L), Cbor::Bytes(@sha2.hash(digested[:], kind=Sha256))),
          ]),
        ),
      ]),
    ),
    ("deviceKeyInfo", Cbor::text_map([("deviceKey", Cbor::Map([]))])),
    (
      "validityInfo",
      Cbor::text_map([
        ("signed", Cbor::Tag(0L, Cbor::Text("2026-01-01T00:00:00Z"))),
        ("validFrom", Cbor::Tag(0L, Cbor::Text("2026-01-01T00:00:00Z"))),
        ("validUntil", Cbor::Tag(0L, Cbor::Text("2027-01-01T00:00:00Z"))),
      ]),
    ),
  ])
  let payload = mso.encode()
  let header = Cbor::Map([(Cbor::Int(1L), Cbor::Int(-257L))]).encode()
  let signature = signing.sign(cose_signing_input(header, payload))
  let document = Cbor::text_map([
    ("docType", Cbor::Text("org.iso.18013.5.1.mDL")),
    (
      "issuerSigned",
      Cbor::text_map([
        (
          "nameSpaces",
          Cbor::text_map([
            (
              "org.iso.18013.5.1",
              Cbor::Array([Cbor::Tag(24L, Cbor::Bytes(presented))]),
            ),
          ]),
        ),
        (
          "issuerAuth",
          Cbor::Tag(
            18L,
            Cbor::Array([
              Cbor::Bytes(header),
              Cbor::Map([]),
              Cbor::Bytes(payload),
              Cbor::Bytes(signature),
            ]),
          ),
        ),
      ]),
    ),
  ])
  @base64.encode(document.encode(), padding=false, url_safe=true)
}

///|
/// One element, as the issuer would encode an `IssuerSignedItem`.
fn mdoc_item(name : String, value : String) -> Cbor {
  Cbor::text_map([
    ("digestID", Cbor::Int(0L)),
    ("random", Cbor::Bytes(Bytes::from_array([1, 2, 3, 4]))),
    ("elementIdentifier", Cbor::Text(name)),
    ("elementValue", Cbor::Text(value)),
  ])
}

///|
/// The failure message of a rejected credential, or "" when it verified.
fn mdoc_failure(
  credential : String,
  verify_issuer : (Bytes, Bytes, Bytes) -> Bool,
) -> String {
  match verify_mdoc(credential, verify_issuer~) {
    Ok(_) => ""
    Err(message) => message
  }
}

///|
test "an mdoc credential carries its claims as signed elements" {
  let (engine, issuer, provider) = mdoc_engine(Ref(1000L), true)
  let holder = generate_key("mdoc-holder", 1000L)
  let credential = mdoc_credential(engine, holder)
  let verified = verify_mdoc(
    credential,
    verify_issuer=mdoc_issuer_verifier(issuer),
  ).unwrap()
  assert_eq(verified.doc_type, "org.iso.18013.5.1.mDL")
  // The namespace follows the document type, and every claim is an element.
  let elements = match verified.elements.get("org.iso.18013.5.1") {
    Some(elements) => elements
    None => fail("expected the document's namespace")
  }
  assert_eq(elements.get("name"), Some(Cbor::Text("Alice (test)")))
  // Validity is written by the issuer as a CBOR tdate.
  assert_true(verified.valid_from.has_suffix("Z"))
  assert_true(verified.valid_until.has_suffix("Z"))
  assert_true(verified.valid_from < verified.valid_until)
  // Discovery advertises the format and the document type, not a `vct`.
  let metadata = provider.credential_issuer_metadata()
  let supported = match metadata {
    { "credential_configurations_supported": Object(supported), .. } =>
      supported
    _ => fail("expected the credential issuer metadata")
  }
  let entry = match supported.get("identity") {
    Some(entry) => entry
    _ => fail("expected the configuration")
  }
  assert_eq(
    Cbor::field(cbor_of_json(entry), "format"),
    Some(Cbor::Text("mso_mdoc")),
  )
  assert_eq(
    Cbor::field(cbor_of_json(entry), "doctype"),
    Some(Cbor::Text("org.iso.18013.5.1.mDL")),
  )
}

///|
test "an mdoc credential is refused when anything does not line up" {
  let (engine, issuer, _) = mdoc_engine(Ref(1000L), true)
  let holder = generate_key("mdoc-holder-2", 1000L)
  let credential = mdoc_credential(engine, holder)
  // A signature by another key is not this issuer's.
  let other = generate_key("mdoc-other", 1000L)
  assert_eq(
    mdoc_failure(credential, mdoc_issuer_verifier(other)),
    "the issuer signature does not verify",
  )
  // A changed byte no longer parses or no longer hashes.
  let bytes = decode_base64url(credential).unwrap()
  let altered = bytes.to_array()
  let middle = altered.length() / 2
  altered[middle] = (altered[middle].to_int() ^ 0x01).to_byte()
  let tampered = @base64.encode(
    Bytes::from_array(altered),
    padding=false,
    url_safe=true,
  )
  assert_true(mdoc_failure(tampered, mdoc_issuer_verifier(issuer)) != "")
  // An element the MSO did not digest is refused even with a valid signature.
  let signing = issuer.private_key()
  let mismatch = mdoc_from_parts(
    signing,
    mdoc_item("name", "Mallory").encode(),
    mdoc_item("name", "Alice (test)").encode(),
  )
  assert_eq(
    mdoc_failure(mismatch, mdoc_issuer_verifier(issuer)),
    "an element does not match its digest",
  )
}

///|
test "a deployment without a credential key cannot issue mdoc" {
  let (engine, _, _) = mdoc_engine(Ref(1000L), false)
  let holder = generate_key("mdoc-holder-3", 1000L)
  let (_, access, nonce) = vci_start(engine)
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(holder, nonce, "https://id.example.com"),
      },
    })
    is Err({ error: "invalid_request", .. }),
  )
}
