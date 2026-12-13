///|
/// A persisted RSA signing key. The secret is the deterministic entropy stream
/// the key was generated from: replaying it reconstructs the same key, which is
/// what makes the identity stable across restarts. `n`/`e` are kept so a restored
/// key can be checked against the public half before it signs anything.
///
/// The seed is private key material. Keep the key file out of version control and
/// readable only by the service account, exactly as a private key file would be.
pub(all) struct KeyRecord {
  kid : String
  seed : String
  n : String
  e : String
  created_at : Int64
  retired_at : Int64?
}

///|
/// How long a retired key is still published, so tokens signed just before a
/// rotation keep verifying for their lifetime plus client cache time.
pub let key_overlap_seconds : Int64 = 7L * 24L * 60L * 60L

///|
/// Entropy source that records exactly the bytes it hands to RSA generation. The
/// recorded stream is what a restart replays, so no private component ever has to
/// leave the crypto library.
priv struct EntropyRecorder {
  log : Array[Byte]
}

///|
impl @moonseed.Source for EntropyRecorder with fn fill(self, target) {
  let bytes = match @env.rand(target.length()) {
    Some(bytes) => bytes
    None => raise @moonseed.Unavailable::Platform
  }
  for i = 0; i < target.length(); i = i + 1 {
    target[i] = bytes[i]
    self.log.push(bytes[i])
  }
}

///|
fn encode_key_part(bytes : BytesView) -> String {
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
fn decode_key_part(text : StringView) -> Bytes raise {
  let sb = StringBuilder()
  sb.write_string(text.to_owned())
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true)
}

///|
/// Generate a key from the operating system's entropy while recording the stream,
/// so the same key can be rebuilt on the next start without exporting private
/// components.
pub fn generate_key(
  kid : String,
  now : Int64,
  bits~ : Int32 = 2048,
) -> KeyRecord raise {
  let recorder = EntropyRecorder::{ log: [], }
  let key = @rsa.PrivateKey::generate(
    recorder,
    bits~,
    digest=Sha256,
    scheme=Pkcs1,
  )
  let public = key.public()
  {
    kid,
    seed: encode_key_part(Bytes::from_array(recorder.log)),
    n: encode_key_part(public.modulus()),
    e: encode_key_part(public.exponent()),
    created_at: now,
    retired_at: None,
  }
}

///|
/// Rebuild the signing key from its record and verify it still matches the stored
/// public modulus. A mismatch is an error, never a silently different key.
pub fn KeyRecord::private_key(self : KeyRecord) -> @rsa.PrivateKey raise {
  let seed = decode_key_part(self.seed)
  let source = @moonseed.Replay::new(seed)
  let key = @rsa.PrivateKey::generate(
    source,
    bits=2048,
    digest=Sha256,
    scheme=Pkcs1,
  )
  let public = key.public()
  guard encode_key_part(public.modulus()) == self.n &&
    encode_key_part(public.exponent()) == self.e else {
    raise KeyRestoreFailed
  }
  key
}

///|
pub suberror KeyRestoreFailed {
  KeyRestoreFailed
}

///|
pub fn KeyRecord::to_json(self : KeyRecord) -> Json {
  let fields : Map[String, Json] = {
    "kid": Json::string(self.kid),
    "seed": Json::string(self.seed),
    "n": Json::string(self.n),
    "e": Json::string(self.e),
    "created_at": Json::number(self.created_at.to_double()),
  }
  if self.retired_at is Some(retired) {
    fields["retired_at"] = Json::number(retired.to_double())
  }
  Json::object(fields)
}

///|
fn key_record(json : Json) -> Result[KeyRecord, String] {
  guard json
    is {
      "kid": String(kid),
      "seed": String(seed),
      "n": String(n),
      "e": String(e),
      "created_at": Number(created_at, ..),
      ..
    } &&
    !kid.is_empty() &&
    !seed.is_empty() &&
    !n.is_empty() &&
    !e.is_empty() else {
    return Err("malformed key record")
  }
  let retired_at = match json {
    { "retired_at": Number(value, ..), .. } => Some(value.to_int64())
    _ => None
  }
  Ok({ kid, seed, n, e, created_at: created_at.to_int64(), retired_at, })
}

///|
pub fn keys_to_json(keys : Array[KeyRecord]) -> Json {
  Json::array(keys.map(key => key.to_json()))
}

///|
/// Parse a stored key list. Duplicate kids are rejected so a rotation can never
/// make two different keys answer to the same identifier.
pub fn keys_from_json(json : Json) -> Result[Array[KeyRecord], String] {
  guard json is Array(items) else { return Err("key list must be an array") }
  let keys : Array[KeyRecord] = []
  for item in items {
    let key = match key_record(item) {
      Ok(key) => key
      Err(error) => return Err(error)
    }
    guard !keys.any(existing => existing.kid == key.kid) else {
      return Err("duplicate kid " + key.kid)
    }
    keys.push(key)
  }
  Ok(keys)
}

///|
/// The key used for new signatures: the most recently created active key.
pub fn active_key(keys : Array[KeyRecord]) -> KeyRecord? {
  let mut found : KeyRecord? = None
  for key in keys {
    if key.retired_at is None {
      match found {
        Some(current) if current.created_at > key.created_at => ()
        _ => found = Some(key)
      }
    }
  }
  found
}

///|
/// Whether a key still belongs in JWKS: active keys always do, retired keys
/// until `key_overlap_seconds` after retirement.
pub fn key_is_published(key : KeyRecord, now : Int64) -> Bool {
  match key.retired_at {
    None => true
    Some(retired) => now < retired + key_overlap_seconds
  }
}

///|
/// Public JWKS for the keys that are still within their verification window.
/// Only public components are emitted; seeds never leave the host.
pub fn jwks_for(keys : Array[KeyRecord], now : Int64) -> Json {
  let published : Array[Json] = []
  for key in keys {
    if key_is_published(key, now) {
      published.push({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": key.kid,
        "n": key.n,
        "e": key.e,
      })
    }
  }
  { "keys": Json::array(published) }
}

///|
/// Retire every active key as of `now`, returning the updated list. The caller
/// appends the new active key.
pub fn retire_active(keys : Array[KeyRecord], now : Int64) -> Array[KeyRecord] {
  keys.map(key => {
    if key.retired_at is None {
      { ..key, retired_at: Some(now), }
    } else {
      key
    }
  })
}

///|
/// A persisted ECDH-ES agreement key (RFC 7518 §4.6). Only the public point is
/// published; the private scalar stays here, the same way a signing key does.
///
/// P-256 is the one curve every JOSE stack implements, so it is the only one this
/// build issues. The scalar is stored rather than a seed: an agreement key is not
/// rotated by replaying entropy, and a restore re-derives the key from it.
pub(all) struct AgreementKey {
  kid : String
  curve : String
  d : String
  x : String
  y : String
  created_at : Int64
}

///|
pub let agreement_curve : String = "P-256"

///|
pub fn generate_agreement_key(kid : String, now : Int64) -> AgreementKey raise {
  let recorder = EntropyRecorder::{ log: [], }
  let key = @ecdsa.PrivateKey::generate(recorder, curve=@curve.P256)
  let (x, y) = key.public().xy()
  {
    kid,
    curve: agreement_curve,
    d: encode_key_part(key.bytes()),
    x: encode_key_part(x),
    y: encode_key_part(y),
    created_at: now,
  }
}

///|
/// The private scalar, big-endian and as long as the curve: what
/// `Identity::Agreement` takes. The key is rebuilt first, so a scalar that no longer
/// matches the stored point is refused instead of producing a token nobody can open.
pub fn AgreementKey::private_scalar(self : AgreementKey) -> Bytes raise {
  let scalar = decode_key_part(self.d)
  let key = @ecdsa.PrivateKey::new(scalar, curve=@curve.P256)
  let (x, y) = key.public().xy()
  guard encode_key_part(x) == self.x && encode_key_part(y) == self.y else {
    raise KeyRestoreFailed
  }
  scalar
}

///|
/// The uncompressed public point, `04 ∥ X ∥ Y`: what `Key::Agreement` takes and what
/// a JWK's `x`/`y` describe between them.
pub fn AgreementKey::public_point(self : AgreementKey) -> Bytes raise {
  let x = decode_key_part(self.x)
  let y = decode_key_part(self.y)
  let point : Array[Byte] = [0x04]
  for byte in x {
    point.push(byte)
  }
  for byte in y {
    point.push(byte)
  }
  Bytes::from_array(point)
}

///|
pub fn AgreementKey::to_json(self : AgreementKey) -> Json {
  {
    "kid": Json::string(self.kid),
    "curve": Json::string(self.curve),
    "d": Json::string(self.d),
    "x": Json::string(self.x),
    "y": Json::string(self.y),
    "created_at": Json::number(self.created_at.to_double()),
  }
}

///|
pub fn AgreementKey::from_json(json : Json) -> AgreementKey? {
  guard json
    is {
      "kid": String(kid),
      "curve": String(curve),
      "d": String(d),
      "x": String(x),
      "y": String(y),
      "created_at": Number(created_at, ..),
      ..
    } else {
    return None
  }
  Some({ kid, curve, d, x, y, created_at: created_at.to_int64(), })
}

///|
/// The JWK a client encrypts to: the public half only, marked for encryption and for
/// ECDH-ES key agreement.
pub fn AgreementKey::jwk(self : AgreementKey) -> Json {
  {
    "kty": Json::string("EC"),
    "use": Json::string("enc"),
    "alg": Json::string("ECDH-ES"),
    "crv": Json::string(self.curve),
    "kid": Json::string(self.kid),
    "x": Json::string(self.x),
    "y": Json::string(self.y),
  }
}
