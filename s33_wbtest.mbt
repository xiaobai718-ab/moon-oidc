///|
/// S33: OID4VCI deferred issuance (OID4VCI §9). The wallet asks for a credential the
/// deployment cannot sign yet; the answer is a transaction it polls, and the same
/// credential endpoint later hands the credential over — once.

///|
/// Defer a credential and return the transaction id the deployment answered with.
fn deferred_transaction(
  engine : AuthorizationServer,
  access : String,
  holder : KeyRecord,
  nonce : String,
) -> String raise {
  let accepted = engine
    .defer_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(holder, nonce, "https://id.example.com"),
      },
    })
    .unwrap()
  match accepted {
    { "transaction_id": String(id), "interval": Number(interval, ..), .. } => {
      assert_true(interval.to_int() > 0)
      id
    }
    _ => fail("expected a deferred transaction")
  }
}

///|
test "a deferred credential is polled until the issuer releases it" {
  let now = Ref(1000L)
  let engine = vci_engine(now)
  let holder = generate_key("deferred-key", 1000L)
  let (_, access, nonce) = vci_start(engine)
  let transaction_id = deferred_transaction(engine, access, holder, nonce)
  // Before the deployment is ready, polling answers with the same transaction.
  let pending = engine.deferred_credential(access, transaction_id).unwrap()
  let echoed = match pending {
    Pending({ "transaction_id": String(id), .. }) => id
    _ => fail("expected a pending transaction")
  }
  assert_eq(echoed, transaction_id)
  // Once the host releases it, the credential comes out of the same endpoint.
  assert_true(engine.release_deferred(transaction_id))
  let ready = engine.deferred_credential(access, transaction_id).unwrap()
  let credential = match ready {
    Ready({ "format": String(format), "credential": String(credential), .. }) => {
      assert_eq(format, credential_format_jwt_vc)
      credential
    }
    _ => fail("expected the credential")
  }
  assert_true(credential.contains("demo-user"))
  // It is handed over exactly once: the transaction is gone afterwards.
  assert_true(
    engine.deferred_credential(access, transaction_id)
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "a deferred credential cannot be claimed without its transaction" {
  let now = Ref(1000L)
  let engine = vci_engine(now)
  let holder = generate_key("deferred-key-2", 1000L)
  let (_, access, nonce) = vci_start(engine)
  let body : Json = {
    "credential_configuration_id": "identity",
    "proof": {
      "proof_type": "jwt",
      "jwt": vci_proof(holder, nonce, "https://id.example.com"),
    },
  }
  let transaction_id = deferred_transaction(engine, access, holder, nonce)
  // The proof was spent by the deferral itself, so it cannot open a second one.
  assert_true(
    engine.defer_credential(access, body) is Err({ error: "invalid_proof", .. }),
  )
  // A transaction nobody handed out, and one nobody can release.
  assert_true(
    engine.deferred_credential(access, "not-a-transaction")
    is Err({ error: "invalid_request", .. }),
  )
  assert_false(engine.release_deferred("not-a-transaction"))
  // A transaction that sat unreleased past its lifetime is dead, and releasing it
  // afterwards finds nothing either. A fresh token keeps the token's own expiry out
  // of the way, so what is refused here is the transaction.
  now.val += deferred_credential_lifetime + 1L
  let (_, fresh_access, _) = vci_start(engine)
  assert_true(
    engine.deferred_credential(fresh_access, transaction_id)
    is Err({ error: "invalid_request", .. }),
  )
  assert_false(engine.release_deferred(transaction_id))
}
