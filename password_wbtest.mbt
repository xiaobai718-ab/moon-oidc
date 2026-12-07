///|
fn hex_digit(n : Int32) -> String {
  match n {
    0 => "0"
    1 => "1"
    2 => "2"
    3 => "3"
    4 => "4"
    5 => "5"
    6 => "6"
    7 => "7"
    8 => "8"
    9 => "9"
    10 => "a"
    11 => "b"
    12 => "c"
    13 => "d"
    14 => "e"
    _ => "f"
  }
}

///|
/// Hex encoding for comparing against published PBKDF2 vectors.
fn hex(bytes : BytesView) -> String {
  let out = StringBuilder()
  for b in bytes {
    let n = b.to_int()
    out.write_string(hex_digit(n >> 4))
    out.write_string(hex_digit(n & 15))
  }
  out.to_string()
}

///|
/// Published PBKDF2-HMAC-SHA256 vectors with P="password", S="salt", dkLen=32
/// (RFC 7914 appendix B / RFC 6070 analogue for SHA-256).
test "PBKDF2-HMAC-SHA256 matches published vectors" {
  assert_eq(
    hex(pbkdf2_sha256(b"password", b"salt", 1, 32)),
    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
  )
  assert_eq(
    hex(pbkdf2_sha256(b"password", b"salt", 2, 32)),
    "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
  )
  assert_eq(
    hex(pbkdf2_sha256(b"password", b"salt", 4096, 32)),
    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
  )
}

///|
test "PBKDF2-HMAC-SHA256 matches RFC 7914 vectors including multi block output" {
  assert_eq(
    hex(pbkdf2_sha256(b"passwd", b"salt", 1, 64)),
    "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
  )
  assert_eq(
    hex(pbkdf2_sha256(b"Password", b"NaCl", 80_000, 64)),
    "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
  )
}

///|
test "password hash round trip rejects wrong and malformed records" {
  let salt = b"0123456789abcdef"
  let encoded = hash_password("correct horse", salt, iterations=10_000)
  assert_true(encoded.has_prefix("pbkdf2-sha256$10000$"))
  assert_true(verify_password("correct horse", encoded))
  assert_false(verify_password("correct horse ", encoded))
  assert_false(verify_password("", encoded))
  // A different salt yields a different record for the same password.
  assert_true(
    hash_password("correct horse", b"fedcba9876543210", iterations=10_000) !=
    encoded,
  )
}

///|
test "unsupported or truncated password records never authenticate" {
  let salt = b"0123456789abcdef"
  let encoded = hash_password("secret", salt, iterations=10_000)
  let parts = encoded.split("$").collect()
  assert_false(verify_password("secret", "secret"))
  assert_false(verify_password("secret", ""))
  assert_false(
    verify_password("secret", "sha256$10000$\{parts[2]}$\{parts[3]}"),
  )
  assert_false(
    verify_password("secret", "pbkdf2-sha256$9999$\{parts[2]}$\{parts[3]}"),
  )
  assert_false(
    verify_password("secret", "pbkdf2-sha256$abc$\{parts[2]}$\{parts[3]}"),
  )
  assert_false(
    verify_password("secret", "pbkdf2-sha256$10000$%%%$" + parts[3].to_owned()),
  )
  assert_false(verify_password("secret", "pbkdf2-sha256$10000$\{parts[2]}$AA"))
}
