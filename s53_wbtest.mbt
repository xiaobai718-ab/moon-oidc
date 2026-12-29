///|
/// A deployment that accepts one extra client metadata property
/// (`urn:example:client:tier`), defaults it to `bronze` when absent, accepts
/// `corporate` as well, and records every validator call.
fn tier_policy(
  calls : Array[(ClientMetadataSource, String, Json?)],
) -> ExtraClientMetadata {
  ExtraClientMetadata::new(
    properties=["urn:example:client:tier"],
    validator=Some((source, key, value, metadata) => {
      calls.push((source, key, value))
      match metadata.get("scope") {
        Some(String(_)) => ()
        _ => return Err("scope was not part of the client metadata")
      }
      // Upstream extraClientMetadata.validator may assign a default for the
      // property it is called for.
      if metadata.get(key) is None {
        metadata[key] = Json::string("bronze")
      }
      match metadata.get(key) {
        Some(String(tier)) if tier == "corporate" || tier == "bronze" => Ok(())
        Some(_) => Err("urn:example:client:tier must be corporate or bronze")
        None => Ok(())
      }
    }),
  ).unwrap()
}

///|
test "extra client metadata keeps listed properties and drops the rest" {
  let calls : Array[(ClientMetadataSource, String, Json?)] = []
  let policy = tier_policy(calls)
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "urn:example:client:tier": "corporate",
    "urn:example:client:unlisted": "dropped",
  }
  let parsed = parse_client_registration(
    json,
    "tiered",
    None,
    None,
    extra_client_metadata=policy,
  ).unwrap()
  assert_eq(
    parsed.client.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  // A metadata property the deployment did not list is never kept.
  assert_eq(
    parsed.client.extra_metadata.get("urn:example:client:unlisted"),
    None,
  )
  guard parsed.metadata is Object(fields) else {
    fail("expected registration metadata to be an object")
  }
  assert_eq(
    fields.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  assert_eq(fields.get("urn:example:client:unlisted"), None)
  assert_eq(calls.length(), 1)
  assert_true(
    calls[0]
    is (
      ClientMetadataSource::Registration,
      "urn:example:client:tier",
      Some(String("corporate")),
    ),
  )
}

///|
test "extra client metadata validator assigns defaults and can refuse a client" {
  let calls : Array[(ClientMetadataSource, String, Json?)] = []
  let policy = tier_policy(calls)
  let missing : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
  }
  let parsed = parse_client_registration(
    missing,
    "defaulted",
    None,
    None,
    extra_client_metadata=policy,
  ).unwrap()
  assert_eq(
    parsed.client.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("bronze")),
  )
  guard parsed.metadata is Object(fields) else {
    fail("expected registration metadata to be an object")
  }
  assert_eq(fields.get("urn:example:client:tier"), Some(Json::string("bronze")))
  // The validator runs even when the client did not send the property, so it
  // saw the absent value.
  assert_true(
    calls[0]
    is (ClientMetadataSource::Registration, "urn:example:client:tier", None),
  )
  // A refused value surfaces as a registration error with the validator's
  // reason, as upstream's InvalidClientMetadata does.
  let bad : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "urn:example:client:tier": "platinum",
  }
  assert_true(
    parse_client_registration(
      bad,
      "refused",
      None,
      None,
      extra_client_metadata=policy,
    )
    is Err("urn:example:client:tier must be corporate or bronze"),
  )
}

///|
test "extra client metadata visits every listed property once per request" {
  let calls : Array[(ClientMetadataSource, String, Json?)] = []
  let policy = ExtraClientMetadata::new(
    properties=["urn:x:a", "urn:x:b"],
    validator=Some((source, key, value, _metadata) => {
      calls.push((source, key, value))
      Ok(())
    }),
  ).unwrap()
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
  }
  let parsed = parse_client_registration(
    json,
    "updated",
    None,
    None,
    extra_client_metadata=policy,
    source=ClientMetadataSource::Update,
  ).unwrap()
  assert_eq(calls.length(), 2)
  assert_true(calls[0] is (ClientMetadataSource::Update, "urn:x:a", None))
  assert_true(calls[1] is (ClientMetadataSource::Update, "urn:x:b", None))
  // Properties the client did not send and the validator did not assign stay
  // absent from the stored client.
  assert_true(parsed.client.extra_metadata.is_empty())
}

///|
test "the validator sees modelled metadata and listed properties only" {
  let seen : Array[(Json?, Json?)] = []
  let policy = ExtraClientMetadata::new(
    properties=["urn:example:client:tier"],
    validator=Some((_source, _key, _value, metadata) => {
      seen.push(
        (
          metadata.get("redirect_uris"),
          metadata.get("urn:example:client:unlisted"),
        ),
      )
      Ok(())
    }),
  ).unwrap()
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "urn:example:client:unlisted": "hidden",
  }
  let parsed = parse_client_registration(
    json,
    "visible",
    None,
    None,
    extra_client_metadata=policy,
  ).unwrap()
  assert_eq(
    parsed.client.extra_metadata.get("urn:example:client:unlisted"),
    None,
  )
  assert_eq(seen.length(), 1)
  assert_eq(
    seen[0].0,
    Some(Json::array([Json::string("http://127.0.0.1:8090/callback")])),
  )
  assert_eq(seen[0].1, None)
}

///|
test "configured clients go through the extra metadata validator" {
  let calls : Array[(ClientMetadataSource, String, Json?)] = []
  let policy = tier_policy(calls)
  let client = {
    ..demo_client(),
    extra_metadata: {
      "urn:example:client:tier": Json::string("corporate"),
      "urn:example:client:unlisted": Json::string("dropped"),
    },
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    extra_client_metadata=policy,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.client("demo-web") is Some(configured) else {
    fail("expected the configured client")
  }
  assert_eq(
    configured.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  assert_eq(configured.extra_metadata.get("urn:example:client:unlisted"), None)
  assert_eq(calls.length(), 1)
  assert_true(
    calls[0]
    is (
      ClientMetadataSource::Configured,
      "urn:example:client:tier",
      Some(String("corporate")),
    ),
  )
  // A configured client the validator refuses fails configuration with the
  // client id and the reason.
  let refused = {
    ..demo_client(),
    extra_metadata: { "urn:example:client:tier": Json::string("platinum") },
  }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [refused],
      extra_client_metadata=policy,
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClientMetadata(_)),
  )
  // An empty property name is a configuration error.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      extra_client_metadata={ properties: [""], validator: None, },
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "registered clients keep extra metadata through the store round trip" {
  let calls : Array[(ClientMetadataSource, String, Json?)] = []
  let policy = tier_policy(calls)
  let provider = Provider::new(
    "https://id.example.com",
    [],
    extra_client_metadata=policy,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "urn:example:client:tier": "corporate",
  }
  let parsed = parse_client_registration(
    json,
    "stored-tier",
    None,
    None,
    extra_client_metadata=provider.extra_client_metadata(),
  ).unwrap()
  provider
  .register_dynamic_client(parsed, registration_token_hash("tier-token"))
  .unwrap()
  guard provider.client("stored-tier") is Some(stored) else {
    fail("expected the registered client")
  }
  assert_eq(
    stored.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  // The management endpoint's metadata carries the property too.
  guard provider.registration_metadata("stored-tier") is Some(Object(fields)) else {
    fail("expected stored registration metadata")
  }
  assert_eq(
    fields.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
}

///|
test "the configuration file reads extra_client_metadata and keeps listed client properties" {
  let json =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "extra_client_metadata": { "properties": ["urn:example:client:tier"] },
    #|  "clients": [
    #|    {
    #|      "client_id": "web",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|      "scopes": ["openid", "profile"],
    #|      "urn:example:client:tier": "corporate",
    #|      "urn:example:client:unlisted": "ignored"
    #|    }
    #|  ],
    #|  "users": []
    #|}
  let config = load_config(json, None).unwrap()
  let provider = config.provider()
  guard provider.client("web") is Some(client) else {
    fail("expected the configured client")
  }
  assert_eq(
    client.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  assert_eq(client.extra_metadata.get("urn:example:client:unlisted"), None)
  assert_eq(provider.extra_client_metadata().properties, [
    "urn:example:client:tier",
  ])
  // Malformed extra_client_metadata tables are refused at configuration time.
  let with_extra = fn(table : String) -> String {
    json
    .split("\n")
    .collect()
    .map(line => {
      if line.contains("\"extra_client_metadata\"") {
        "\"extra_client_metadata\": \{table},"
      } else {
        line.to_owned()
      }
    })
    .join("\n")
  }
  assert_true(load_config(with_extra("[]"), None) is Err(InvalidConfig(_)))
  assert_true(
    load_config(with_extra("{\"properties\": \"tier\"}"), None)
    is Err(InvalidConfig(_)),
  )
  assert_true(
    load_config(with_extra("{\"unknown\": []}"), None) is Err(InvalidConfig(_)),
  )
  assert_true(
    load_config(with_extra("{\"properties\": [\"\"]}"), None)
    is Err(InvalidConfig(_)),
  )
}
