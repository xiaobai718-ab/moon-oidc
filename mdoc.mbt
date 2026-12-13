///|
/// mdoc credentials (ISO/IEC 18013-5 §8.3), the `mso_mdoc` format of OID4VCI.
///
/// The issuer builds a `Document` whose `issuerSigned` part carries one signed
/// `IssuerSignedItem` per claim — each with its own random salt, hashed into the
/// `MobileSecurityObject` — and wraps the MSO in a COSE_Sign1 signed with the
/// issuer's credential key. The wallet's key, the one it proved at the credential
/// endpoint, travels in `deviceKeyInfo.deviceKey`, so a presentation is bound to a
/// device.
///
/// What is deliberately not here: `DeviceAuth`, `DeviceResponse`, `x5c` certificate
/// chains and status lists. A device signature belongs to the wallet, a certificate
/// chain belongs to a PKI this deployment does not have, and both are the verifier's
/// to demand — this module issues and checks what the issuer is responsible for.

///|
/// The OID4VCI format identifier for mdoc credentials.
pub let credential_format_mdoc : String = "mso_mdoc"

///|
/// MSO version and digest algorithm this build emits and accepts.
pub let mdoc_version : String = "1.0"

///|
pub let mdoc_digest_algorithm : String = "SHA-256"

///|
/// COSE algorithm identifiers for the two key types this build can bind.
pub let mdoc_cose_rs256 : Int64 = -257L

///|
pub let mdoc_cose_es256 : Int64 = -7L

///|
/// How long an issued mdoc stays valid, in seconds.
pub let mdoc_lifetime : Int64 = 365L * 24L * 60L * 60L

///|
/// What a verifier gets back once a credential checks out: the document type, its
/// validity window as written by the issuer, and every element per namespace.
pub(all) struct MdocCredential {
  doc_type : String
  valid_from : String
  valid_until : String
  elements : Map[String, Map[String, Cbor]]
}

///|
/// The namespace an element lives in. ISO document types end in a short name after
/// the namespace (`org.iso.18013.5.1.mDL` sits in `org.iso.18013.5.1`), which is the
/// convention this build follows when a configuration names only the document type.
pub fn mdoc_namespace(doc_type : String) -> String {
  let mut cut = -1
  for i in 0..<doc_type.length() {
    if doc_type[i] == '.' {
      cut = i
    }
  }
  guard cut > 0 else { return doc_type }
  doc_type[:cut].to_owned()
}

///|
/// Zero-padded decimal, so a timestamp sorts and parses the same everywhere.
fn pad_number(value : Int64, width : Int32) -> String {
  let text = value.to_string()
  let mut padding = ""
  for _ in 0..<(width - text.length()) {
    padding = padding + "0"
  }
  padding + text
}

///|
/// An ISO-8601 UTC timestamp, the `tdate` an mdoc validity window carries.
fn iso_timestamp(seconds : Int64) -> String {
  let clamped = if seconds > 0L { seconds } else { 0L }
  let days = clamped / 86400L
  let rest = clamped - days * 86400L
  // Civil-from-days, the inverse of days-from-civil used by every calendar
  // conversion since Howard Hinnant's write-up.
  let shifted = days + 719468L
  let era = shifted / 146097L
  let doe = shifted - era * 146097L
  let yoe = (doe - doe / 1460L + doe / 36524L - doe / 146096L) / 365L
  let year_of_era = yoe + era * 400L
  let doy = doe - (365L * yoe + yoe / 4L - yoe / 100L)
  let mp = (5L * doy + 2L) / 153L
  let day = doy - (153L * mp + 2L) / 5L + 1L
  let month = if mp < 10L { mp + 3L } else { mp - 9L }
  let year = if month <= 2L { year_of_era + 1L } else { year_of_era }
  let hour = rest / 3600L
  let minute = (rest - hour * 3600L) / 60L
  let second = rest - hour * 3600L - minute * 60L
  pad_number(year, 4) +
  "-" +
  pad_number(month, 2) +
  "-" +
  pad_number(day, 2) +
  "T" +
  pad_number(hour, 2) +
  ":" +
  pad_number(minute, 2) +
  ":" +
  pad_number(second, 2) +
  "Z"
}

///|
/// Sixteen bytes of per-element salt, derived from the deployment's entropy so two
/// credentials never share a digest for the same value.
fn mdoc_salt(seed : String) -> Bytes {
  let digest = @sha2.hash(@utf8.encode(seed), kind=Sha256)
  digest[:16].to_owned()
}

///|
/// base64url without padding, the encoding a wallet sees on the wire.
fn decode_base64url(text : String) -> Result[Bytes, String] {
  let builder = StringBuilder()
  builder.write_string(text)
  while builder.to_string().length() % 4 != 0 {
    builder.write_char('=')
  }
  let bytes = @base64.decode(builder.to_string(), url_safe=true) catch {
    _ => return Err("the credential is not base64url")
  }
  Ok(bytes)
}

///|
/// One JWK member as the byte string a COSE_Key carries.
fn cose_key_member(jwk : Map[String, Json], name : String) -> Cbor {
  match decode_base64url(jwk_field(jwk, name)) {
    Ok(bytes) => Cbor::Bytes(bytes)
    Err(_) => Cbor::Bytes(Bytes::from_array([]))
  }
}

///|
/// The holder key as a COSE_Key, which is what `deviceKeyInfo.deviceKey` holds.
fn cose_key(jwk : Map[String, Json]) -> Cbor {
  match jwk_field(jwk, "kty") {
    "RSA" =>
      Cbor::Map([
        (Cbor::Int(1L), Cbor::Int(3L)),
        (Cbor::Int(3L), Cbor::Int(mdoc_cose_rs256)),
        (Cbor::Int(-1L), cose_key_member(jwk, "n")),
        (Cbor::Int(-2L), cose_key_member(jwk, "e")),
      ])
    "EC" =>
      Cbor::Map([
        (Cbor::Int(1L), Cbor::Int(2L)),
        (Cbor::Int(3L), Cbor::Int(mdoc_cose_es256)),
        (Cbor::Int(-1L), Cbor::Int(1L)),
        (Cbor::Int(-2L), cose_key_member(jwk, "x")),
        (Cbor::Int(-3L), cose_key_member(jwk, "y")),
      ])
    _ => Cbor::Map([])
  }
}

///|
/// The COSE Sig_structure the issuer signs: `["Signature1", protected, h'', payload]`.
fn cose_signing_input(header : Bytes, payload : Bytes) -> Bytes {
  Cbor::Array([
    Cbor::Text("Signature1"),
    Cbor::Bytes(header),
    Cbor::Bytes(Bytes::from_array([])),
    Cbor::Bytes(payload),
  ]).encode()
}

///|
/// One member of a map whose keys are not text, which a COSE_Key needs.
fn cbor_lookup(map : Cbor, key : Cbor) -> Cbor? {
  match map {
    Map(pairs) => {
      let mut found : Cbor? = None
      for (candidate, value) in pairs {
        if candidate == key {
          found = Some(value)
        }
      }
      found
    }
    _ => None
  }
}

///|
/// The text a `tdate` carries, or "" when the value is not one.
fn cbor_date(value : Cbor?) -> String {
  match value {
    Some(Tag(_, Text(text))) => text
    Some(Text(text)) => text
    _ => ""
  }
}

///|
/// Build the `Document` an `mso_mdoc` credential carries (ISO/IEC 18013-5 §8.3.2).
///
/// Each element gets its own salt and its encoded `IssuerSignedItem` is what the MSO
/// digests, so a holder can hand over any subset and the verifier still recomputes
/// every digest. `sign` is the deployment's credential key: it must produce an
/// RS256 (COSE -257) signature over the Sig_structure it is given.
fn build_mdoc(
  doc_type : String,
  space : String,
  claims : Map[String, Json],
  holder_jwk : Map[String, Json],
  issued : Int64,
  valid_until : Int64,
  salt : () -> String,
  sign : (Bytes) -> Bytes,
) -> Bytes {
  let names : Array[String] = []
  for entry in claims {
    names.push(entry.0)
  }
  names.sort()
  let items : Array[Cbor] = []
  let digests : Array[(Cbor, Cbor)] = []
  let mut digest_id = 0L
  for name in names {
    let value = match claims.get(name) {
      Some(value) => value
      None => Json::null()
    }
    let item = Cbor::text_map([
      ("digestID", Cbor::Int(digest_id)),
      ("random", Cbor::Bytes(mdoc_salt(salt()))),
      ("elementIdentifier", Cbor::Text(name)),
      ("elementValue", cbor_of_json(value)),
    ])
    let encoded = item.encode()
    digests.push(
      (Cbor::Int(digest_id), Cbor::Bytes(@sha2.hash(encoded[:], kind=Sha256))),
    )
    // `IssuerSignedItemBytes`: the encoded item behind tag 24.
    items.push(Cbor::Tag(24L, Cbor::Bytes(encoded)))
    digest_id += 1
  }
  let mso = Cbor::text_map([
    ("docType", Cbor::Text(doc_type)),
    ("version", Cbor::Text(mdoc_version)),
    ("digestAlgorithm", Cbor::Text(mdoc_digest_algorithm)),
    ("valueDigests", Cbor::text_map([(space, Cbor::Map(digests))])),
    ("deviceKeyInfo", Cbor::text_map([("deviceKey", cose_key(holder_jwk))])),
    (
      "validityInfo",
      Cbor::text_map([
        ("signed", Cbor::Tag(0L, Cbor::Text(iso_timestamp(issued)))),
        ("validFrom", Cbor::Tag(0L, Cbor::Text(iso_timestamp(issued)))),
        ("validUntil", Cbor::Tag(0L, Cbor::Text(iso_timestamp(valid_until)))),
      ]),
    ),
  ])
  let payload = mso.encode()
  let header = Cbor::Map([(Cbor::Int(1L), Cbor::Int(mdoc_cose_rs256))]).encode()
  let signature = sign(cose_signing_input(header, payload))
  // COSE_Sign1 = #6.18([protected, unprotected, payload, signature]).
  let issuer_auth = Cbor::Tag(
    18L,
    Cbor::Array([
      Cbor::Bytes(header),
      Cbor::Map([]),
      Cbor::Bytes(payload),
      Cbor::Bytes(signature),
    ]),
  )
  Cbor::text_map([
    ("docType", Cbor::Text(doc_type)),
    (
      "issuerSigned",
      Cbor::text_map([
        ("nameSpaces", Cbor::text_map([(space, Cbor::Array(items))])),
        ("issuerAuth", issuer_auth),
      ]),
    ),
  ]).encode()
}

///|
/// Check an `mso_mdoc` credential: the issuer signature over the MSO, and every
/// element against the digest the MSO carries for it.
///
/// `verify_issuer` is the caller's signature check — the protected header, the MSO
/// payload and the signature — because this module holds no issuer keys. What comes
/// back is the document type and the elements, so a caller can decide what to trust;
/// the validity window is returned as written and is the caller's to enforce.
pub fn verify_mdoc(
  credential : String,
  verify_issuer~ : (Bytes, Bytes, Bytes) -> Bool,
) -> Result[MdocCredential, String] {
  let bytes = match decode_base64url(credential) {
    Ok(bytes) => bytes
    Err(error) => return Err(error)
  }
  let document = match Cbor::decode(bytes[:]) {
    Ok((value, _)) => value
    Err(error) => return Err(error)
  }
  let doc_type = match document.field("docType") {
    Some(Text(text)) => text
    _ => return Err("the mdoc names no document type")
  }
  let issuer_signed = match document.field("issuerSigned") {
    Some(value) => value
    _ => return Err("the mdoc carries no issuerSigned")
  }
  let name_spaces = match issuer_signed.field("nameSpaces") {
    Some(value) => value
    _ => return Err("the mdoc carries no nameSpaces")
  }
  let (header, payload, signature) = match issuer_signed.field("issuerAuth") {
    Some(Tag(_, Array(parts))) if parts.length() == 4 =>
      match (parts[0], parts[2], parts[3]) {
        (Bytes(header), Bytes(payload), Bytes(signature)) =>
          (header, payload, signature)
        _ => return Err("the issuerAuth is not a COSE_Sign1")
      }
    _ => return Err("the mdoc carries no issuerAuth")
  }
  guard verify_issuer(header, payload, signature) else {
    return Err("the issuer signature does not verify")
  }
  let mso = match Cbor::decode(payload[:]) {
    Ok((value, _)) => value
    Err(_) => return Err("the issuerAuth payload is not CBOR")
  }
  let mso_doc_type = match mso.field("docType") {
    Some(Text(text)) => text
    _ => ""
  }
  guard mso_doc_type == doc_type else {
    return Err("the MSO names another document type")
  }
  let algorithm = match mso.field("digestAlgorithm") {
    Some(Text(text)) => text
    _ => ""
  }
  guard algorithm == mdoc_digest_algorithm else {
    return Err("the MSO uses another digest algorithm")
  }
  let value_digests = match mso.field("valueDigests") {
    Some(value) => value
    _ => return Err("the MSO carries no valueDigests")
  }
  let validity = match mso.field("validityInfo") {
    Some(value) => value
    _ => return Err("the MSO carries no validityInfo")
  }
  let elements : Map[String, Map[String, Cbor]] = Map([])
  let namespaces = match name_spaces {
    Map(pairs) => pairs
    _ => return Err("nameSpaces is not a map")
  }
  for entry in namespaces {
    let (namespace_key, items) = entry
    let space = match namespace_key {
      Text(text) => text
      _ => return Err("a namespace name is not text")
    }
    let digests = match cbor_lookup(value_digests, namespace_key) {
      Some(value) => value
      _ => return Err("a namespace has no digests in the MSO")
    }
    let entries = match items {
      Array(items) => items
      _ => return Err("a namespace is not an array of items")
    }
    let collected : Map[String, Cbor] = Map([])
    for item in entries {
      let encoded = match item {
        Tag(24L, Bytes(data)) => data
        _ => return Err("an element is not an IssuerSignedItemBytes")
      }
      let decoded = match Cbor::decode(encoded[:]) {
        Ok((value, _)) => value
        Err(_) => return Err("an IssuerSignedItem is not CBOR")
      }
      let digest_id = match decoded.field("digestID") {
        Some(Int(value)) => value
        _ => return Err("an element has no digestID")
      }
      let name = match decoded.field("elementIdentifier") {
        Some(Text(text)) => text
        _ => return Err("an element has no name")
      }
      let value = match decoded.field("elementValue") {
        Some(value) => value
        _ => return Err("an element has no value")
      }
      let expected = match cbor_lookup(digests, Cbor::Int(digest_id)) {
        Some(Bytes(digest)) => digest
        _ => return Err("an element has no digest in the MSO")
      }
      guard @sha2.hash(encoded[:], kind=Sha256) == expected else {
        return Err("an element does not match its digest")
      }
      collected[name] = value
    }
    elements[space] = collected
  }
  Ok({
    doc_type,
    valid_from: cbor_date(validity.field("validFrom")),
    valid_until: cbor_date(validity.field("validUntil")),
    elements,
  })
}
