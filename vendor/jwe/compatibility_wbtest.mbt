// Generated test-only Authlib P-521 JWE, also decrypted by upstream JOSE.
// The ephemeral coordinates use minimal 65-byte encodings. This private scalar
// belongs exclusively to the generated test vector and is never a service key.

///|
test "minimally encoded P-521 coordinates preserve original authenticated header" {
  let token = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOEdDTSIsImN0eSI6IkpXVCIsImtpZCI6ImVuYy1FUzUxMi1Nc1JHMDdiOVRPU3AiLCJlcGsiOnsiY3J2IjoiUC01MjEiLCJ4IjoiNlNDQXhJb25iZGZvbnkzUUo3WEppTndWcTRua3FHRUNkMFZrLUxIWWY2NFZwRUF3QS1HYkRKMGNCUXB3ZHpFaW1OY3hlNzBxQkZTZXREM0hKWm1XX1o4IiwieSI6Ims1UVNqMEhDb00xY01SaXlCaFVRVjkxbERYMnlGdVB0V3pzQlNNZ05fSW9ZZ0hOWlNVaVM3NWNqZ1FfWkgyREFkT0x5MVVMbkFteGtCd3pNaEh3RV9jOCIsImt0eSI6IkVDIn19..0ldZrDSDOPBeZhqB.XtWzIjRerxgJWssEQo_lamVtuEtXRy9Q53Kyrr_0Fxz7E79sE-IkqXzPQRFSToMZAQI2QH5vxO8L0oSDYo3A-0a6G_XwCEolJtYC4cUv1QdCSrbqPcPISunMhg726rmgKS3rCcVKLvCnjX3HaUj26j6VeDUtM5pRtnowlzNF9snnz42qJxDQseCWeLo-vObP_JxloFONs_abO_GJaAOh_Lq0kQKSJV5vxo0dWAR9sPoRR7LeivRlK1kHTouANv7oFTf-9b1oFmFIigfnyme8Yp9FuIoPVQjU8_P_GtlzprAGOoJJPo0F1scguDpf8OMNYV8DUuDk3PsNobKe1hbxdZUSfrcay14BLU3zzNob9onGHfLEXjtULOaPCGpLiK0qVAfZij6NC33WDl6nOs9HBwC91JGj8HHYYxg-hT9y8YRV2qFW0se7MrQrC3vSebgGoDUjDGgajAkk1rAriH3xTLekNrQG-h9tVWbcFQ2M5KVIaDLyW1BEfZ5S_myWG4Dz_szNqwj-zzhIWJE9c2KKSHdbzgEPznZcFd6YMorIWOWMXcDP4FyzHTAyQkzMAXyhCXwjM0UFmk1TDh9BocLipB7iWTk6J1dqH1k44uM6WXem7FEQkOBtB6KIjjEv2Z4s_2pwm2nFgZjwNSQK1l0DqfVoKbljnJc4lZ_lcb44yby1Ditq0cwqnR1u9pYAX-7dkrHnUCJy_i777RcLah2icbOiD8zu5BgnDIY4N0H1MsWq_-dJfO99kjpv16TdN5iU8oKpfXA-SsHxHlJnctN7Cnfw.fFe8MP7LVXfy2N_7yac0lA"
  let scalar = @base64.decode(
    "AcCAs5dcgl-RIYAdk3Uc_vJVYL11p3N0o6Ck8vPusjXrUAYx4b4ydSgKjtZCuIyJDcg6lL4JPDNFeIHIu6qQRGPG",
    kind=Url,
    padding=false,
  )
  let plain = decrypt(
    token,
    key=Agreement(@curve.P521, scalar),
    alg=EcdhEs,
    enc=A128Gcm,
  )
  assert_eq(plain.length(), 594)
  let parts = token.split(".").collect()
  let first = if parts[4].has_prefix("A") { "B" } else { "A" }
  let tampered = parts[:4].join(".") + "." + first + parts[4][1:].to_owned()
  let accepted = try {
    decrypt(
      tampered,
      key=Agreement(@curve.P521, scalar),
      alg=EcdhEs,
      enc=A128Gcm,
    )
    |> ignore
    true
  } catch {
    _ => false
  }
  assert_true(!accepted)
}
