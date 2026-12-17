///|
/// Deterministic rotating server challenges (upstream `lib/helpers/challenge.js`).
/// A challenge is derived from a 32-byte secret, a time step and an info string,
/// so every instance sharing the secret agrees without storing state.
pub struct ServerChallenge {
  priv secret : Bytes
  priv info : String
}

///|
/// Challenge step length in seconds (`STEP` upstream).
pub let challenge_step : Int64 = 60L

///|
/// How long a presented challenge remains acceptable (upstream
/// `CHALLENGE_OK_WINDOW`: five steps).
pub let challenge_ok_window : Int64 = 300L

///|
/// A 64-bit big-endian value, used as the HKDF salt for a step.
fn be64(value : Int64) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<8 {
    let shift = (7 - i) * 8
    out.push(((value >> shift) & 0xFFL).to_int().to_byte())
  }
  Bytes::from_array(out)
}

///|
/// HKDF-SHA-256 (RFC 5869) for a single 32-byte output block, matching Node's
/// `hkdfSync('sha256', secret, salt, info, 32)`.
fn hkdf_sha256_32(ikm : BytesView, salt : BytesView, info : BytesView) -> Bytes {
  let prk = hmac_sha256(salt, ikm)
  let data : Array[Byte] = []
  for b in info {
    data.push(b)
  }
  data.push((1).to_byte())
  hmac_sha256(prk, Bytes::from_array(data))
}

///|
/// Create a challenge generator. The secret must be exactly 32 bytes and the
/// info string non-empty, as upstream enforces.
pub fn ServerChallenge::new(
  secret : Bytes,
  info : String,
) -> Result[ServerChallenge, String] {
  guard secret.length() == 32 else {
    return Err("Challenge secret must be a 32-byte Buffer instance")
  }
  guard !info.is_empty() else {
    return Err("Challenge info must be a non-empty string")
  }
  Ok({ secret: Bytes::from_array(secret.to_array()), info, })
}

///|
/// The challenge value for one time step.
fn ServerChallenge::value(self : ServerChallenge, step : Int64) -> String {
  let derived = hkdf_sha256_32(self.secret, be64(step), @utf8.encode(self.info))
  @base64.encode(derived, padding=false, url_safe=true)
}

///|
/// The challenge a client should present next: the value for `step + 1`.
pub fn ServerChallenge::next_challenge(
  self : ServerChallenge,
  now : Int64,
) -> String {
  let step = now / challenge_step
  self.value(step + 1L)
}

///|
/// Whether a presented challenge matches any value in the ±2 step window.
pub fn ServerChallenge::check_challenge(
  self : ServerChallenge,
  challenge : String,
  now : Int64,
) -> Bool {
  let step = now / challenge_step
  let presented = @utf8.encode(challenge)
  for offset in -2L..<=2L {
    let candidate = @utf8.encode(self.value(step + offset))
    if constant_time_equal(candidate, presented) {
      return true
    }
  }
  false
}
