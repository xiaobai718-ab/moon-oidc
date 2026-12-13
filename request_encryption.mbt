///|
/// Opening an encrypted request object (RFC 9101 §5.3).
///
/// A client may seal its signed request object to this deployment. Two key
/// algorithms are supported: `RSA-OAEP-256` with the RSA encryption key, and
/// `ECDH-ES` (RFC 7518 §4.6) with an elliptic-curve key, where the JWE header
/// carries the ephemeral public point and the deployment's private scalar completes
/// the agreement. The algorithm is read from the JWE header rather than assumed, so
/// a deployment that publishes both opens either.

///|
/// The key-management algorithms an encrypted request object may name: the RSA one, and
/// the elliptic-curve family — direct agreement plus the three AES key-wrap variants
/// RFC 7518 §4.6 defines.
pub let request_object_encryption_algs : Array[String] = [
  "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
]

///|
/// Open an encrypted request object into the signed JWT it wraps.
///
/// `rsa` is the deployment's RSA encryption key, `agreement` its key-agreement key.
/// Only the one the header names has to be present; a header naming an algorithm
/// this build does not implement, or asking for a key the deployment does not hold,
/// is refused rather than guessed at.
pub fn open_request_object(
  value : StringView,
  rsa~ : @rsa.PrivateKey? = None,
  agreement~ : AgreementKey? = None,
) -> Result[String, String] {
  let parts = value.split(".").collect()
  guard parts.length() == 5 else {
    return Err("an encrypted request object has five parts")
  }
  let header_bytes = decode_dpop_part(parts[0]) catch {
    _ => return Err("the request object header is malformed")
  }
  let header_text = @utf8.decode(header_bytes) catch {
    _ => return Err("the request object header is not UTF-8")
  }
  let header = @json.parse(header_text) catch {
    _ => return Err("the request object header is not JSON")
  }
  let algorithm = match header {
    { "alg": String(name), .. } => name
    _ => return Err("the request object names no key algorithm")
  }
  let enc_name = match header {
    { "enc": String(name), .. } => name
    _ => return Err("the request object names no content encryption")
  }
  guard request_object_encryption_algs.contains(algorithm) else {
    return Err("the request object uses an unsupported key algorithm")
  }
  let enc = @jwe.Enc::of(enc_name) catch {
    _ => return Err("the request object uses an unsupported content encryption")
  }
  let alg = @jwe.Alg::of(algorithm) catch {
    _ => return Err("the request object uses an unsupported key algorithm")
  }
  let identity = if algorithm.has_prefix("ECDH-ES") {
    match agreement {
      Some(key) => {
        let scalar = key.private_scalar() catch {
          _ => return Err("this deployment's key agreement key is unreadable")
        }
        @jwe.Identity::Agreement(@curve.P256, scalar)
      }
      None => return Err("this deployment holds no key agreement key")
    }
  } else {
    match rsa {
      Some(key) => @jwe.Identity::Rsa(key)
      None => return Err("this deployment holds no RSA encryption key")
    }
  }
  let plain = @jwe.decrypt(value, key=identity, alg~, enc~) catch {
    _ => return Err("the request object cannot be opened")
  }
  let text = @utf8.decode(plain) catch {
    _ => return Err("the request object is not UTF-8")
  }
  Ok(text)
}
