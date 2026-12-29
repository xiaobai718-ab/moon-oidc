///|
/// Persist the private JWKs before publishing or signing with them. A malformed
/// existing file stops startup; it must not silently rotate an issuer key.
async fn load_jose_signing_keys(
  data_dir : String,
) -> Map[String, @oidc.JoseKey] {
  let path = data_dir + "/signing-jose.json"
  let text = @fs.read_text(path) catch { _ => "" }
  let raw = if text.is_empty() {
    let keys : Map[String, Json] = Map([])
    for alg in ["ES256", "ES384", "ES512", "Ed25519"] {
      keys[alg] = @oidc.generate_signing_jwk(
        alg,
        "sig-" + alg + "-" + random_id()[:12].to_owned(),
      ).unwrap()
    }
    let json = Json::object(keys)
    @fs.write_text(path, json.stringify())
    json
  } else {
    @json.parse(text) catch {
      _ => abort("Malformed issuer signing keys: " + path)
    }
  }
  guard raw is Object(fields) else {
    abort("Invalid issuer signing keys: " + path)
  }
  let keys : Map[String, @oidc.JoseKey] = Map([])
  for alg in ["ES256", "ES384", "ES512", "Ed25519"] {
    let key = @oidc.JoseKey::new(fields.get(alg).unwrap_or(Json::null())).unwrap()
    guard key.sign({ "startup": true }, alg) is Ok(_) else {
      abort("Invalid private issuer signing key: " + alg)
    }
    keys[alg] = key
  }
  keys["EdDSA"] = keys["Ed25519"]
  keys
}

///|
async fn load_request_agreement_keys(data_dir : String) -> Array[Json] {
  let path = data_dir + "/enc-ec-extra.json"
  let text = @fs.read_text(path) catch { _ => "" }
  if text.is_empty() {
    let keys : Array[Json] = []
    for alg in ["ES384", "ES512"] {
      guard @oidc.generate_signing_jwk(
          alg,
          "enc-" + alg + "-" + random_id()[:12].to_owned(),
        ).unwrap()
        is Object(fields) else {
        abort("Cannot generate request agreement key")
      }
      fields.remove("alg")
      fields["use"] = "enc"
      keys.push(Json::object(fields))
    }
    @fs.write_text(path, Json::array(keys).stringify())
    return keys
  }
  let json = @json.parse(text) catch {
    _ => abort("Malformed request encryption keys: " + path)
  }
  guard json is Array(keys) && keys.length() == 2 else {
    abort("Invalid request encryption keys: " + path)
  }
  for key in keys {
    guard key
      is {
        "kty": String("EC"),
        "use": String("enc"),
        "crv": String(curve),
        "d": String(_),
        ..
      } &&
      ["P-384", "P-521"].contains(curve) &&
      @oidc.JoseKey::new(key) is Ok(_) else {
      abort("Invalid private request agreement key: " + path)
    }
  }
  keys
}
