// Independent Node-generated vectors in, native signatures out. Test utility;
// none of these generated test keys are used by the server.

///|
async fn main {
  let input = @json.parse(@fs.read_text("_build/jose-interop-input.json"))
  guard input is Array(vectors) else { abort("Expected vectors") }
  let output : Array[Json] = []
  for vector in vectors {
    guard vector
      is {
        "alg": String(alg),
        "private_jwk": private_jwk,
        "public_jwk": public_jwk,
        "token": String(token),
        "claims": claims,
        ..
      } else {
      abort("Invalid vector")
    }
    let public_key = @oidc.JoseKey::new(public_jwk).unwrap()
    let private_key = @oidc.JoseKey::new(private_jwk).unwrap()
    guard public_key.verify(token, [alg]) is Ok(actual) && actual == claims else {
      abort("Node signature failed native verification: " + alg)
    }
    let signed = private_key.sign(claims, alg, typ=Some("JWT")).unwrap()
    guard public_key.verify(signed, [alg]) is Ok(actual) && actual == claims else {
      abort("Native signature failed local verification: " + alg)
    }
    guard public_key.verify(token, ["unsupported"]) is Err(_) else {
      abort("Algorithm allow-list bypass")
    }
    let client : Map[String, Json] = {
      "client_id": "interop-client",
      "redirect_uris": ["https://rp.example/callback"],
      "scopes": ["openid"],
      "token_endpoint_auth_method": Json::string(
        if alg.has_prefix("HS") {
          "client_secret_jwt"
        } else {
          "private_key_jwt"
        },
      ),
      "token_endpoint_auth_signing_alg": Json::string(alg),
      "client_jwks": Json::array(
        if alg.has_prefix("HS") {
          []
        } else {
          [public_jwk]
        },
      ),
    }
    if vector is { "secret": String(secret), .. } {
      client["client_secret_jwt_key"] = Json::string(secret)
    }
    let config : Json = {
      "issuer": "https://interop.example",
      "clients": Json::array([Json::object(client)]),
      "users": [],
      "enabledJWA": {
        "clientAuthSigningAlgValues": Json::array(
          @oidc.jose_signing_algorithms().map(Json::string),
        ),
        "requestObjectSigningAlgValues": Json::array(
          @oidc.jose_signing_algorithms().map(Json::string),
        ),
      },
    }
    let provider = @oidc.load_config(config.stringify(), None)
      .unwrap()
      .provider()
    guard provider.authenticate_client(
        "interop-client",
        assertion=Some(token),
        assertion_type=Some(@oidc.client_assertion_type_jwt),
        audience="https://interop.example/token",
        now=1000L,
      )
      is Ok(_) else {
      abort("Native client assertion verification failed: " + alg)
    }
    guard provider.authenticate_client(
        "interop-client",
        assertion=Some(token),
        assertion_type=Some(@oidc.client_assertion_type_jwt),
        audience="https://interop.example/token",
        now=1000L,
      )
      is Err(_) else {
      abort("Client assertion replay accepted: " + alg)
    }
    let runtime_client = provider.client("interop-client").unwrap()
    guard @oidc.authorization_request_from_request_object(
        runtime_client,
        token,
        provider.issuer(),
        1000L,
        allowed_algs=@oidc.jose_signing_algorithms(),
      )
      is Ok(_) else {
      abort("JAR verification failed: " + alg)
    }
    output.push({ "alg": Json::string(alg), "token": Json::string(signed) })
  }
  @fs.write_text(
    "_build/jose-interop-output.json",
    Json::array(output).stringify(),
  )
  println(
    "Native JOSE verified and signed " +
    output.length().to_string() +
    " algorithm vectors",
  )
}
