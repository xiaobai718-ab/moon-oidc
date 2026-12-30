///|
async test "registration fetch adapter controls transport while the host enforces response limits" {
  let requests : Array[@oidc.FetchRequest] = []
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [],
    fetch_adapter=Some(request => {
      requests.push(request)
      Ok({
        status: 200,
        headers: { "cache-control": "max-age=45" },
        body: b"{}",
      })
    }),
  ).unwrap()
  let (text, headers) = fetch_registration_response(
    "https://metadata.example.com/client.json",
    provider=Some(provider),
    purpose="client_id metadata document",
    max_bytes=32,
  ).unwrap()
  assert_eq(text, "{}")
  assert_eq(headers.get("Cache-Control"), Some("max-age=45"))
  assert_eq(requests.length(), 1)
  assert_eq(requests[0].http_method, "GET")
  assert_eq(requests[0].redirect, "manual")
  assert_eq(requests[0].timeout_ms, 2500)
  assert_eq(requests[0].max_response_bytes, 32)
  assert_eq(requests[0].purpose, "client_id metadata document")
  assert_eq(requests[0].headers.get("accept"), Some("application/json"))
  assert_true(
    fetch_registration_response(
      "https://metadata.example.com/client.json",
      provider=Some(provider),
      max_bytes=1,
    )
    is Err("is larger than the allowed limit"),
  )
  assert_true(
    fetch_registration_response(
      "http://metadata.example.com/client.json",
      provider=Some(provider),
    )
    is Err(_),
  )
  assert_eq(requests.length(), 2)
}

///|
async test "fetch adapter status failures and timeouts do not produce documents" {
  let refused = @oidc.Provider::new(
    "https://id.example.com",
    [],
    fetch_adapter=Some(_ => {
      Ok({
        status: 302,
        headers: { "Location": "https://other.example.com" },
        body: b"redirect",
      })
    }),
  ).unwrap()
  assert_true(
    fetch_registration_document(
      "https://metadata.example.com/a",
      provider=Some(refused),
    )
    is Err("answered 302"),
  )
  let failed = @oidc.Provider::new(
    "https://id.example.com",
    [],
    fetch_adapter=Some(_ => Err("transport refused")),
  ).unwrap()
  assert_true(
    fetch_registration_document(
      "https://metadata.example.com/a",
      provider=Some(failed),
    )
    is Err("transport refused"),
  )
  let blocked = @oidc.Provider::new(
    "https://id.example.com",
    [],
    fetch_adapter=Some(_ => {
      @async.sleep(60000)
      Ok({ status: 200, headers: Map([]), body: b"{}", })
    }),
  ).unwrap()
  assert_true(
    fetch_registration_document(
      "https://metadata.example.com/a",
      provider=Some(blocked),
    )
    is Err("fetch failed or timed out"),
  )
}

///|
async test "fetch rejects special-use IP literals and localhost before calling adapter" {
  let calls = Ref(0)
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [],
    fetch_adapter=Some(_ => {
      calls.val += 1
      Ok({ status: 200, headers: Map([]), body: b"{}", })
    }),
  ).unwrap()
  for
    url in [
      "https://127.0.0.1/client.json", "https://[::1]/client.json", "https://localhost/client.json",
      "https://dev.localhost/client.json", "https://10.1.2.3/client.json", "https://169.254.169.254/latest/meta-data",
      "https://192.168.1.1/client.json", "https://198.18.0.1/client.json",
    ] {
    assert_true(
      fetch_registration_response(url, provider=Some(provider))
      is Err("hostname resolves to a special-use IP address"),
    )
  }
  assert_eq(calls.val, 0)
  // A normal public hostname still reaches the injected adapter.
  match
    fetch_registration_response(
      "https://metadata.example.com/client.json",
      provider=Some(provider),
    ) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_eq(calls.val, 1)
}
