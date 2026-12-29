///|
/// Opening an encrypted request object (RFC 9101 §5.3).
///
/// Native RSA-OAEP, ECDH-ES and symmetric dir/AES wrapping with all implemented
/// content ciphers. Provider-facing callers apply the configured allow-lists;
/// this key-level helper also enforces JWK kid/use/alg/key_ops when supplied.

///|
/// Implemented key-management algorithms; enabledJWA may allow a smaller set.
pub let request_object_encryption_algs : Array[String] = supported_jwe_key_algorithms()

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
  rsa_kid~ : String? = None,
  agreement~ : AgreementKey? = None,
  keys~ : Array[Json] = [],
  shared_secret~ : String? = None,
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
  if header is Object(fields) &&
    (fields.contains("zip") || fields.contains("crit")) {
    return Err(
      "Compressed or critical-header request objects are not supported",
    )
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
  let kid = match header {
    { "kid": String(kid), .. } => Some(kid)
    _ => None
  }
  let ephemeral_curve = match header {
    { "epk": { "crv": String(curve), .. }, .. } => Some(curve)
    _ => None
  }
  for json in keys {
    let key = @jwk.Jwk::read(json) catch { _ => continue }
    if (kid is Some(_) && kid != key.id()) ||
      (key.usage() is Some(usage) && usage != "enc") ||
      (key.alg() is Some(alg) && alg != algorithm) {
      continue
    }
    let identity = match key.material() {
      Rsa(modulus~, exponent~, secret=Some(secret)) if algorithm.has_prefix(
          "RSA-",
        ) => {
        if json is Object(fields) &&
          fields.contains("key_ops") &&
          !key.ops().contains("decrypt") {
          continue
        }
        let private = @rsa.PrivateKey::new(modulus, exponent, secret) catch {
          _ => continue
        }
        @jwe.Identity::Rsa(private)
      }
      Ec(curve~, secret=Some(secret), ..) if algorithm.has_prefix("ECDH-ES") => {
        if ephemeral_curve != Some(curve) {
          continue
        }
        if json is Object(fields) &&
          fields.contains("key_ops") &&
          !key.ops().contains("deriveBits") {
          continue
        }
        let curve = match curve {
          "P-256" => @curve.P256
          "P-384" => @curve.P384
          "P-521" => @curve.P521
          _ => continue
        }
        @jwe.Identity::Agreement(curve, secret)
      }
      _ => continue
    }
    let plain = @jwe.decrypt(value, key=identity, alg~, enc~) catch {
      _ => continue
    }
    let text = @utf8.decode(plain) catch {
      _ => return Err("the request object is not UTF-8")
    }
    return Ok(text)
  }
  let identity = if symmetric_jwe(algorithm) {
    match shared_secret {
      Some(secret) =>
        @jwe.Identity::Shared(
          derive_encryption_secret(secret, algorithm, enc_name),
        )
      None => return Err("the client has no shared encryption secret")
    }
  } else if algorithm.has_prefix("ECDH-ES") {
    match agreement {
      Some(key) => {
        if kid is Some(kid) && kid != key.kid {
          return Err("the request object cannot be opened")
        }
        let scalar = key.private_scalar() catch {
          _ => return Err("this deployment's key agreement key is unreadable")
        }
        @jwe.Identity::Agreement(@curve.P256, scalar)
      }
      None => return Err("this deployment holds no key agreement key")
    }
  } else {
    match rsa {
      Some(key) => {
        if kid is Some(_) && rsa_kid is Some(_) && kid != rsa_kid {
          return Err("the request object cannot be opened")
        }
        @jwe.Identity::Rsa(key)
      }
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
