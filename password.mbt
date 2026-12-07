///|
/// Password storage format: `pbkdf2-sha256$<iterations>$<salt>$<derived key>`,
/// with salt and key encoded as unpadded base64url. Plaintext passwords and
/// ordinary fast hashes (SHA-256 of the password) are never accepted here.
pub let password_iterations : Int32 = 210_000

///|
/// Salt length in bytes for newly hashed passwords.
pub let password_salt_bytes : Int32 = 16

///|
/// HMAC-SHA256 built from the MoonBit crypto dependency rather than a private
/// hash implementation.
fn hmac_sha256(key : BytesView, data : BytesView) -> Bytes {
  @hmac.mac(key, data, () => @sha2.Hasher::new(kind=Sha256))
}

///|
fn be32(value : Int32) -> Array[Byte] {
  [
    ((value >> 24) & 0xFF).to_byte(),
    ((value >> 16) & 0xFF).to_byte(),
    ((value >> 8) & 0xFF).to_byte(),
    (value & 0xFF).to_byte(),
  ]
}

///|
/// PBKDF2-HMAC-SHA256 (RFC 8018). Each 32-byte block costs `iterations` HMAC
/// calls, so only the blocks the requested length needs are derived.
pub fn pbkdf2_sha256(
  password : BytesView,
  salt : BytesView,
  iterations : Int32,
  length : Int32,
) -> Bytes {
  guard iterations > 0 && length > 0 else { abort("Invalid PBKDF2 parameters") }
  let blocks = (length + 31) / 32
  let out : Array[Byte] = []
  for offset in 0..<blocks {
    let block = offset + 1
    let seed : Array[Byte] = []
    for b in salt {
      seed.push(b)
    }
    for b in be32(block) {
      seed.push(b)
    }
    let first = hmac_sha256(password, Bytes::from_array(seed))
    let acc = first.to_array()
    let mut previous = first
    let mut round = 1
    while round < iterations {
      let next = hmac_sha256(password, previous)
      for i in 0..<acc.length() {
        acc[i] = (acc[i].to_int() ^ next[i].to_int()).to_byte()
      }
      previous = next
      round += 1
    }
    for b in acc {
      out.push(b)
    }
  }
  let trimmed : Array[Byte] = []
  for i in 0..<length {
    trimmed.push(out[i])
  }
  Bytes::from_array(trimmed)
}

///|
fn encode_b64url(bytes : BytesView) -> String {
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
fn decode_b64url(text : StringView) -> Bytes raise {
  let sb = StringBuilder()
  sb.write_string(text.to_owned())
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true)
}

///|
/// Encode a password for storage. The caller supplies a cryptographically
/// random salt; the derivation parameters travel with the hash so they can be
/// raised later without invalidating existing records.
pub fn hash_password(
  password : String,
  salt : Bytes,
  iterations~ : Int32 = password_iterations,
) -> String {
  let key = pbkdf2_sha256(@utf8.encode(password), salt, iterations, 32)
  "pbkdf2-sha256" +
  "$" +
  iterations.to_string() +
  "$" +
  encode_b64url(salt) +
  "$" +
  encode_b64url(key)
}

///|
/// Compare without an early exit so a mismatch does not leak the position of
/// the first differing byte.
fn constant_time_equal(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
/// Verify a password against a stored `pbkdf2-sha256$...` record. Malformed
/// records, unknown algorithms and out-of-range parameters verify as false
/// instead of throwing, so a bad configuration cannot authenticate anyone.
pub fn verify_password(password : String, encoded : String) -> Bool {
  let parts = encoded.split("$").collect()
  guard parts.length() == 4 && parts[0].to_owned() == "pbkdf2-sha256" else {
    return false
  }
  let iterations : Int32 = @string.from_str(parts[1].to_owned()) catch {
    _ => return false
  }
  guard iterations >= 10_000 && iterations <= 10_000_000 else { return false }
  let salt = decode_b64url(parts[2]) catch { _ => return false }
  let expected = decode_b64url(parts[3]) catch { _ => return false }
  guard !salt.is_empty() && expected.length() >= 16 else { return false }
  let actual = pbkdf2_sha256(
    @utf8.encode(password),
    salt,
    iterations,
    expected.length(),
  )
  constant_time_equal(actual, expected)
}
