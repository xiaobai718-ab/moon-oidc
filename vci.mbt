///|
/// OID4VCI: a minimal, honest subset. A deployment lists the credentials it can
/// issue; the host hands a wallet a pre-authorized code; the wallet exchanges that
/// code for an access token carrying a `c_nonce`; and the credential endpoint
/// issues a JWT-VC once the wallet proves possession of a key with that nonce.
///
/// This is not the whole of OID4VCI: the authorization-code flow, deferred
/// issuance, `credential_offer_uri` and the mdoc formats are not all here, and the
/// docs say so rather than implying coverage.

///|
pub let grant_type_pre_authorized_code : String = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

///|
pub let credential_format_jwt_vc : String = "jwt_vc_json"

///|
/// How long a `c_nonce` and a pre-authorized code stay usable.
pub let vci_nonce_lifetime : Int64 = 300L

///|
/// A selectively disclosable credential (SD-JWT, draft-ietf-oauth-sd-jwt-vc).
pub let credential_format_sd_jwt : String = "vc+sd-jwt"

///|
/// The hash that turns a disclosure into the digest a credential carries.
pub let sd_jwt_alg : String = "sha-256"

///|
/// A pre-authorized code: short-lived, single use, never written into the snapshot.
priv struct PreAuthorizedGrant {
  subject : String
  configuration : String
  expires : Int64
}

///|
fn pre_authorized_key(code : String) -> String {
  store_key("preauth", code)
}

///|
fn pre_authorized_entry(grant : PreAuthorizedGrant) -> Json {
  {
    "subject": Json::string(grant.subject),
    "configuration": Json::string(grant.configuration),
    "expires": Json::number(grant.expires.to_double()),
  }
}

///|
fn pre_authorized_restore(json : Json) -> PreAuthorizedGrant? {
  guard json
    is {
      "subject": String(subject),
      "configuration": String(configuration),
      "expires": Number(expires, ..),
      ..
    } else {
    return None
  }
  Some({ subject, configuration, expires: expires.to_int64(), })
}

///|
/// The credential configuration with this id, if this deployment issues it.
pub fn Provider::credential(
  self : Provider,
  id : String,
) -> CredentialConfiguration? {
  for credential in self.credentials {
    if credential.id == id {
      return Some(credential)
    }
  }
  None
}

///|
/// Whether any credential this deployment issues is granted by one of these scopes.
pub fn Provider::credential_scope(
  self : Provider,
  scopes : Array[String],
) -> Bool {
  self.credentials.any(credential => scopes.contains(credential.scope))
}

///|
/// OID4VCI §6.1: a token that grants a credential scope carries a `c_nonce`, so a
/// wallet can build its proof from the token response itself. That is all the
/// authorization-code variant needs to reach the same credential endpoint as the
/// pre-authorized one. Tokens granting no credential scope are left untouched.
fn AuthorizationServer::add_credential_nonce(
  self : AuthorizationServer,
  response : Map[String, Json],
  scopes : Array[String],
  details : Array[Json],
) -> Unit {
  guard self.provider.credential_scope(scopes) || !details.is_empty() else {
    return
  }
  response["c_nonce"] = Json::string(self.issue_vci_nonce())
  response["c_nonce_expires_in"] = Json::number(vci_nonce_lifetime.to_double())
}

///|
/// What a wallet needs to discover this deployment as a credential issuer
/// (OID4VCI 1.0 §11.2).
pub fn Provider::credential_issuer_metadata(self : Provider) -> Json {
  let supported : Map[String, Json] = Map([])
  for credential in self.credentials {
    // The format published is the one this configuration will actually issue.
    if !credential.doc_type.is_empty() {
      supported[credential.id] = {
        "format": Json::string(credential_format_mdoc),
        "doctype": Json::string(credential.doc_type),
        "scope": Json::string(credential.scope),
      }
    } else {
      let format = if credential.selective.is_empty() {
        credential_format_jwt_vc
      } else {
        credential_format_sd_jwt
      }
      supported[credential.id] = {
        "format": Json::string(format),
        "vct": Json::string(credential.vct),
        "scope": Json::string(credential.scope),
      }
    }
  }
  {
    "credential_issuer": Json::string(self.issuer),
    "credential_endpoint": Json::string(
      self.issuer + self.routes().credential(),
    ),
    "nonce_endpoint": Json::string(self.issuer + self.routes().challenge()),
    "authorization_servers": Json::array([Json::string(self.issuer)]),
    "token_endpoint": Json::string(self.issuer + self.routes().token()),
    "credential_configurations_supported": Json::object(supported),
  }
}

///|
pub fn AuthorizationServer::issue_vci_nonce(
  self : AuthorizationServer,
) -> String {
  let nonce = (self.random)()
  (self.store.put)(
    store_key("cnonce", nonce),
    Json::number(((self.clock)() + vci_nonce_lifetime).to_double()),
  )
  nonce
}

///|
/// Spend a `c_nonce`: it is valid once, and only while it has not expired.
fn AuthorizationServer::consume_vci_nonce(
  self : AuthorizationServer,
  nonce : String,
) -> Bool {
  let expires = match (self.store.get)(store_key("cnonce", nonce)) {
    Some(Number(value, ..)) => value.to_int64()
    _ => 0L
  }
  if expires <= (self.clock)() {
    return false
  }
  (self.store.delete)(store_key("cnonce", nonce))
  true
}

///|
/// How long a `credential_offer_uri` can be dereferenced (OID4VCI §4.1.2). Short,
/// because the URI is itself a bearer capability: whoever holds it reads the offer,
/// and the offer carries a pre-authorized code.
pub let credential_offer_uri_lifetime : Int64 = 120L

///|
fn credential_offer_key(id : String) -> String {
  store_key("offer", id)
}

///|
/// Deliver an offer as a URI instead of inline (OID4VCI §4.1.2). The offer itself is
/// stored under an unguessable id and handed out once, so a wallet that loses the
/// response asks for another offer rather than replaying a URI.
pub fn AuthorizationServer::credential_offer_uri(
  self : AuthorizationServer,
  configuration_id : String,
  subject : String,
  expires~ : Int64 = 120L,
) -> Result[String, OAuthError] {
  guard self.store.count("offer") < 4096 else {
    return Err(
      oauth_error("temporarily_unavailable", "Too many credential offers"),
    )
  }
  let offer = match self.credential_offer(configuration_id, subject, expires~) {
    Ok(offer) => offer
    Err(error) => return Err(error)
  }
  let id = (self.random)()
  (self.store.put)(credential_offer_key(id), {
    "offer": offer,
    "expires": Json::number(
      ((self.clock)() + credential_offer_uri_lifetime).to_double(),
    ),
  })
  Ok(self.provider.issuer + "/credential_offer/" + id)
}

///|
/// The offer behind a `credential_offer_uri`, once. The record is dropped on the first
/// read, so a URI that leaks after the wallet used it buys nothing.
pub fn AuthorizationServer::credential_offer_at(
  self : AuthorizationServer,
  id : String,
) -> Result[Json, OAuthError] {
  let record = match (self.store.get)(credential_offer_key(id)) {
    Some(record) => record
    None =>
      return Err(oauth_error("invalid_request", "Unknown credential offer"))
  }
  (self.store.delete)(credential_offer_key(id))
  let expires = match record {
    { "expires": Number(value, ..), .. } => value.to_int64()
    _ => 0L
  }
  guard expires > (self.clock)() else {
    return Err(
      oauth_error("invalid_request", "The credential offer has expired"),
    )
  }
  match record {
    { "offer": offer, .. } => Ok(offer)
    _ => Err(oauth_error("invalid_request", "Unknown credential offer"))
  }
}

///|
/// Hand a wallet a pre-authorized code for one credential of one subject. A host
/// calls this when it decides a user should receive a credential; the returned
/// document is the OID4VCI credential offer.
pub fn AuthorizationServer::credential_offer(
  self : AuthorizationServer,
  configuration_id : String,
  subject : String,
  expires~ : Int64 = 120L,
) -> Result[Json, OAuthError] {
  let configuration = match self.provider.credential(configuration_id) {
    Some(configuration) => configuration
    None =>
      return Err(
        oauth_error("invalid_request", "Unknown credential configuration"),
      )
  }
  guard expires > 0L else {
    return Err(oauth_error("invalid_request", "expires must be positive"))
  }
  guard self.accounts.account(subject) is Some(_) else {
    return Err(oauth_error("invalid_request", "Unknown subject"))
  }
  guard self.store.count("preauth") < 4096 else {
    return Err(
      oauth_error("temporarily_unavailable", "Too many pre-authorized codes"),
    )
  }
  let code = (self.random)()
  (self.store.put)(
    pre_authorized_key(code),
    pre_authorized_entry({
      subject,
      configuration: configuration.id,
      expires: (self.clock)() + expires,
    }),
  )
  let grants : Map[String, Json] = Map([])
  grants[grant_type_pre_authorized_code] = Json::object({
    "pre-authorized_code": Json::string(code),
  })
  Ok({
    "credential_issuer": Json::string(self.provider.issuer),
    "credential_configuration_ids": Json::array([Json::string(configuration.id)]),
    "grants": Json::object(grants),
  })
}

///|
/// Exchange a pre-authorized code for an access token that can fetch one
/// credential, plus the `c_nonce` the credential request must echo (OID4VCI §6.1).
pub fn AuthorizationServer::pre_authorized_code_token(
  self : AuthorizationServer,
  pre_authorized_code : String,
  client_id : String,
  client_secret~ : String? = None,
  client_assertion~ : String? = None,
  client_assertion_type~ : String? = None,
  tls_client_subject~ : String? = None,
  tls_context~ : MtlsContext? = None,
  attestation~ : String? = None,
  attestation_pop~ : String? = None,
  dpop_proof~ : String? = None,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
) -> Result[Json, OAuthError] {
  let mtls_cert = mtls_binding(tls_context, mtls_cert)
  match
    self.provider.authenticate_client(
      client_id,
      secret=client_secret,
      assertion=client_assertion,
      assertion_type=client_assertion_type,
      tls_subject=tls_client_subject,
      tls_context~,
      attestation~,
      attestation_pop~,
      dpop_jkt~,
      dpop_proof~,
      audience=self.provider.issuer() + "/token",
      now=(self.clock)(),
    ) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let grant = match (self.store.get)(pre_authorized_key(pre_authorized_code)) {
    Some(record) =>
      match pre_authorized_restore(record) {
        Some(grant) => grant
        None =>
          return Err(
            oauth_error("invalid_grant", "Unknown pre-authorized code"),
          )
      }
    None =>
      return Err(oauth_error("invalid_grant", "Unknown pre-authorized code"))
  }
  // Single use: a second redemption is a replay, whatever the outcome.
  (self.store.delete)(pre_authorized_key(pre_authorized_code))
  guard grant.expires > (self.clock)() else {
    return Err(
      oauth_error("invalid_grant", "The pre-authorized code has expired"),
    )
  }
  let configuration = match self.provider.credential(grant.configuration) {
    Some(configuration) => configuration
    None =>
      return Err(
        oauth_error(
          "invalid_grant", "The offered credential is no longer issued",
        ),
      )
  }
  let cert = self.bound_cert(mtls_cert)
  match self.require_sender_constraint(client_id, dpop_jkt, cert) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  guard self.store.count("access") < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  let request : ValidatedAuthorization = {
    client_id,
    redirect_uri: "",
    response_type: "code",
    response_mode: response_mode_query,
    scopes: [configuration.scope],
    code_challenge: "",
    state: None,
    nonce: None,
    prompt: [],
    max_age: None,
    resources: [],
    authorization_details: [],
    claims: None,
    extra: Map([]),
  }
  let access_token = match
    self.issue_access_token(
      request,
      grant.subject,
      (self.clock)(),
      None,
      dpop_jkt,
      cert~,
    ) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  self.tell("grant.success", data={ "client_id": Json::string(client_id) })
  let nonce = self.issue_vci_nonce()
  Ok({
    "access_token": Json::string(access_token),
    "token_type": Json::string(
      if dpop_jkt is Some(_) {
        "DPoP"
      } else {
        "Bearer"
      },
    ),
    "expires_in": Json::number(
      self.issued_token_lifetime(access_token).to_double(),
    ),
    "scope": Json::string(self.issued_token_scope(access_token)),
    "c_nonce": Json::string(nonce),
    "c_nonce_expires_in": Json::number(vci_nonce_lifetime.to_double()),
  })
}

///|
/// Check the wallet's proof of possession: an inline-JWK JWS over the request,
/// with this issuer as the audience and a live `c_nonce`. The nonce is spent and
/// the key that signed the proof comes back, so the credential can be bound to it.
fn AuthorizationServer::check_credential_proof(
  self : AuthorizationServer,
  jwt : String,
) -> Result[Map[String, Json], OAuthError] {
  let parts = jwt.split(".").collect()
  guard parts.length() == 3 else {
    return Err(oauth_error("invalid_proof", "The proof is not a JWS"))
  }
  let header_bytes = decode_dpop_part(parts[0]) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof header"))
  }
  let header_text = @utf8.decode(header_bytes) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof header"))
  }
  let header = @json.parse(header_text) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof header"))
  }
  let claims_bytes = decode_dpop_part(parts[1]) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof claims"))
  }
  let claims_text = @utf8.decode(claims_bytes) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof claims"))
  }
  let claims = @json.parse(claims_text) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof claims"))
  }
  let (jwk, alg) = match header {
    Object(fields) => {
      let jwk = match fields.get("jwk") {
        Some(Object(jwk)) => jwk
        _ =>
          return Err(
            oauth_error("invalid_proof", "The proof must carry a jwk header"),
          )
      }
      let alg = match fields.get("alg") {
        Some(String(value)) => value
        _ => return Err(oauth_error("invalid_proof", "The proof has no alg"))
      }
      (jwk, alg)
    }
    _ => return Err(oauth_error("invalid_proof", "Malformed proof header"))
  }
  let signature = decode_dpop_part(parts[2]) catch {
    _ => return Err(oauth_error("invalid_proof", "Malformed proof signature"))
  }
  let input = @utf8.encode(parts[0].to_owned() + "." + parts[1].to_owned())
  ignore(
    verify_dpop_signature(jwk, alg, input, signature) catch {
      _ =>
        return Err(
          oauth_error("invalid_proof", "The proof signature does not verify"),
        )
    },
  )
  let audience = match claims {
    { "aud": String(value), .. } => value
    _ => ""
  }
  guard audience == self.provider.issuer else {
    return Err(
      oauth_error(
        "invalid_proof", "The proof audience must be this credential issuer",
      ),
    )
  }
  let nonce = match claims {
    { "nonce": String(value), .. } => value
    _ =>
      return Err(oauth_error("invalid_proof", "The proof carries no c_nonce"))
  }
  guard self.consume_vci_nonce(nonce) else {
    return Err(oauth_error("invalid_proof", "Unknown or expired c_nonce"))
  }
  Ok(jwk)
}

///|
/// Issue one JWT-VC (OID4VCI §8) after checking the token, the scope and the
/// wallet's proof. A fresh `c_nonce` comes back for the next request.
pub fn AuthorizationServer::issue_credential(
  self : AuthorizationServer,
  token : String,
  request : Json,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  // A deferred credential was bound to a holder key when the wallet first asked, so
  // polling carries no proof: the key comes from the stored transaction.
  holder~ : Map[String, Json]? = None,
) -> Result[Json, OAuthError] {
  let grant = match self.live_access_grant(token) {
    Some(grant) => grant
    None =>
      return Err(
        oauth_error("invalid_token", "Invalid or expired access token"),
      )
  }
  if grant.jkt is Some(expected) && dpop_jkt != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching DPoP proof is required"),
    )
  }
  if grant.cert is Some(expected) &&
    self.bound_cert(mtls_cert) != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching client certificate is required"),
    )
  }
  let configuration_id = match request {
    { "credential_configuration_id": String(value), .. } => value
    _ =>
      return Err(
        oauth_error(
          "invalid_request", "credential_configuration_id is required",
        ),
      )
  }
  let configuration = match self.provider.credential(configuration_id) {
    Some(configuration) => configuration
    None =>
      return Err(
        oauth_error("invalid_request", "Unknown credential configuration"),
      )
  }
  guard grant.request.scopes.contains(configuration.scope) ||
    authorization_details_grant(
      grant.request.authorization_details,
      configuration.id,
    ) else {
    return Err(
      oauth_error(
        "insufficient_scope", "This token does not grant that credential",
      ),
    )
  }
  let holder_key = match holder {
    Some(key) => key
    None => {
      let proof = match request {
        { "proof": Object(fields), .. } => fields
        _ => return Err(oauth_error("invalid_proof", "A proof is required"))
      }
      let proof_type = match proof.get("proof_type") {
        Some(String(value)) => value
        _ => ""
      }
      guard proof_type == "jwt" else {
        return Err(
          oauth_error("invalid_proof", "Only jwt proofs are supported"),
        )
      }
      let jwt = match proof.get("jwt") {
        Some(String(value)) => value
        _ =>
          return Err(oauth_error("invalid_proof", "The proof jwt is missing"))
      }
      match self.check_credential_proof(jwt) {
        Ok(key) => key
        Err(error) => return Err(error)
      }
    }
  }
  let claims = match self.accounts.claims(grant.subject, configuration.claims) {
    Some(claims) => claims
    None => return Err(oauth_error("invalid_token", "Unknown subject"))
  }
  // mdoc (ISO/IEC 18013-5): one salted, digested element per claim inside a CBOR
  // document whose MSO is signed with the credential key and bound to the key the
  // wallet just proved.
  if !configuration.doc_type.is_empty() {
    let sign = match self.mdoc_sign {
      Some(sign) => sign
      None =>
        return Err(
          oauth_error(
            "invalid_request", "This deployment cannot sign mdoc credentials",
          ),
        )
    }
    let issued = (self.clock)()
    let document = build_mdoc(
      configuration.doc_type,
      mdoc_namespace(configuration.doc_type),
      claims,
      holder_key,
      issued,
      issued + mdoc_lifetime,
      () => (self.random)(),
      sign,
    )
    let nonce = self.issue_vci_nonce()
    self.tell("credential.issued")
    return Ok({
      "format": Json::string(credential_format_mdoc),
      "credential": Json::string(
        @base64.encode(document, padding=false, url_safe=true),
      ),
      "c_nonce": Json::string(nonce),
      "c_nonce_expires_in": Json::number(vci_nonce_lifetime.to_double()),
    })
  }
  // SD-JWT: a selectively disclosable claim leaves the credential as a digest and
  // travels beside it as a salted disclosure. The salt is per disclosure, so two
  // credentials never share a digest for the same value.
  let disclosures : Array[String] = []
  let digests : Array[Json] = []
  for name in configuration.selective {
    match claims.get(name) {
      Some(value) => {
        let salt = (self.random)()
        let disclosure : Json = [Json::string(salt), Json::string(name), value]
        let encoded = @base64.encode(
          @utf8.encode(disclosure.stringify()),
          padding=false,
          url_safe=true,
        )
        let digest = @base64.encode(
          @sha2.hash(@utf8.encode(encoded), kind=Sha256),
          padding=false,
          url_safe=true,
        )
        disclosures.push(encoded)
        digests.push(Json::string(digest))
      }
      None => ()
    }
  }
  let subject_claims : Map[String, Json] = Map([])
  for entry in claims {
    if !configuration.selective.contains(entry.0) {
      subject_claims[entry.0] = entry.1
    }
  }
  let pairwise_subject = self.subject_for(
    grant.request.client_id,
    grant.subject,
  )
  subject_claims["id"] = Json::string(pairwise_subject)
  let now = (self.clock)()
  let types : Array[Json] = [
    Json::string("VerifiableCredential"),
    Json::string(configuration.vct),
  ]
  let vc : Map[String, Json] = {
    "type": Json::array(types),
    "credentialSubject": Json::object(subject_claims),
  }
  let document : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(pairwise_subject),
    "iat": Json::number(now.to_double()),
    "jti": Json::string((self.random)()),
    "vc": Json::object(vc),
  }
  if !digests.is_empty() {
    document["_sd"] = Json::array(digests)
    document["_sd_alg"] = Json::string(sd_jwt_alg)
  }
  // SD-JWT VC §3.2.1: the credential is bound to the key the wallet proved with,
  // so a presentation can be tied back to a holder later.
  document["cnf"] = Json::object({ "jwk": Json::object(holder_key) })
  let signed = (self.sign)(Json::object(document))
  // A selectively disclosable credential travels as its issuer JWT followed by its
  // disclosures, so the holder can present any subset later.
  let credential = if disclosures.is_empty() {
    signed
  } else {
    signed + "~" + disclosures.join("~") + "~"
  }
  let format = if disclosures.is_empty() {
    credential_format_jwt_vc
  } else {
    credential_format_sd_jwt
  }
  let nonce = self.issue_vci_nonce()
  self.tell("credential.issued")
  Ok({
    "format": Json::string(format),
    "credential": Json::string(credential),
    "c_nonce": Json::string(nonce),
    "c_nonce_expires_in": Json::number(vci_nonce_lifetime.to_double()),
  })
}

///|
/// How long a deferred credential (OID4VCI §9) stays claimable.
pub let deferred_credential_lifetime : Int64 = 600L

///|
/// The polling interval a deferred response suggests.
pub let deferred_credential_interval : Int64 = 5L

///|
/// What a deferred credential request returns: the credential itself, or the same
/// transaction to keep polling. A caller maps the two onto 200 and 202.
pub(all) enum DeferredOutcome {
  Ready(Json)
  Pending(Json)
}

///|
/// A credential the issuer took responsibility for but could not issue yet.
priv struct DeferredCredential {
  subject : String
  client_id : String
  configuration : String
  holder : Map[String, Json]
  expires : Int64
  mut ready : Bool
}

///|
fn deferred_key(transaction_id : String) -> String {
  store_key("deferred", transaction_id)
}

///|
fn deferred_entry(record : DeferredCredential) -> Json {
  {
    "subject": Json::string(record.subject),
    "client_id": Json::string(record.client_id),
    "configuration": Json::string(record.configuration),
    "holder": Json::object(record.holder),
    "expires": Json::number(record.expires.to_double()),
    "ready": Json::boolean(record.ready),
  }
}

///|
fn deferred_restore(json : Json) -> DeferredCredential? {
  guard json
    is {
      "subject": String(subject),
      "client_id": String(client_id),
      "configuration": String(configuration),
      "holder": Object(holder),
      "expires": Number(expires, ..),
      ..
    } else {
    return None
  }
  let ready = match json {
    { "ready": True, .. } => true
    _ => false
  }
  Some({
    subject,
    client_id,
    configuration,
    holder,
    expires: expires.to_int64(),
    ready,
  })
}

///|
fn deferred_pending(transaction_id : String) -> Json {
  {
    "transaction_id": Json::string(transaction_id),
    "interval": Json::number(deferred_credential_interval.to_double()),
  }
}

///|
/// Accept a credential request this deployment cannot answer yet (OID4VCI §9). The
/// token, scope, configuration and proof are checked exactly as for an immediate
/// issuance — so a deferral is never a way to skip the proof — the holder key is
/// remembered, and the wallet gets a transaction to poll.
pub fn AuthorizationServer::defer_credential(
  self : AuthorizationServer,
  token : String,
  request : Json,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
) -> Result[Json, OAuthError] {
  let grant = match self.live_access_grant(token) {
    Some(grant) => grant
    None =>
      return Err(
        oauth_error("invalid_token", "Invalid or expired access token"),
      )
  }
  if grant.jkt is Some(expected) && dpop_jkt != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching DPoP proof is required"),
    )
  }
  if grant.cert is Some(expected) &&
    self.bound_cert(mtls_cert) != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching client certificate is required"),
    )
  }
  let configuration_id = match request {
    { "credential_configuration_id": String(value), .. } => value
    _ =>
      return Err(
        oauth_error(
          "invalid_request", "credential_configuration_id is required",
        ),
      )
  }
  let configuration = match self.provider.credential(configuration_id) {
    Some(configuration) => configuration
    None =>
      return Err(
        oauth_error("invalid_request", "Unknown credential configuration"),
      )
  }
  guard grant.request.scopes.contains(configuration.scope) ||
    authorization_details_grant(
      grant.request.authorization_details,
      configuration.id,
    ) else {
    return Err(
      oauth_error(
        "insufficient_scope", "This token does not grant that credential",
      ),
    )
  }
  let proof = match request {
    { "proof": Object(fields), .. } => fields
    _ => return Err(oauth_error("invalid_proof", "A proof is required"))
  }
  let proof_type = match proof.get("proof_type") {
    Some(String(value)) => value
    _ => ""
  }
  guard proof_type == "jwt" else {
    return Err(oauth_error("invalid_proof", "Only jwt proofs are supported"))
  }
  let jwt = match proof.get("jwt") {
    Some(String(value)) => value
    _ => return Err(oauth_error("invalid_proof", "The proof jwt is missing"))
  }
  let holder_key = match self.check_credential_proof(jwt) {
    Ok(key) => key
    Err(error) => return Err(error)
  }
  guard self.store.count("deferred") < 4096 else {
    return Err(
      oauth_error("temporarily_unavailable", "Too many deferred credentials"),
    )
  }
  let transaction_id = (self.random)()
  (self.store.put)(
    deferred_key(transaction_id),
    deferred_entry({
      subject: grant.subject,
      client_id: grant.request.client_id,
      configuration: configuration.id,
      holder: holder_key,
      expires: (self.clock)() + deferred_credential_lifetime,
      ready: false,
    }),
  )
  self.tell("credential.deferred")
  Ok(deferred_pending(transaction_id))
}

///|
/// Mark a deferred credential as ready to be handed over. Issuance is not the
/// wallet's decision, so the host calls this once whatever it was waiting for has
/// happened. Returns whether the transaction was still live.
pub fn AuthorizationServer::release_deferred(
  self : AuthorizationServer,
  transaction_id : String,
) -> Bool {
  match (self.store.get)(deferred_key(transaction_id)) {
    Some(record) =>
      match deferred_restore(record) {
        Some(entry) => {
          guard entry.expires > (self.clock)() else {
            (self.store.delete)(deferred_key(transaction_id))
            return false
          }
          entry.ready = true
          (self.store.put)(deferred_key(transaction_id), deferred_entry(entry))
          true
        }
        None => false
      }
    None => false
  }
}

///|
/// Poll a deferred credential (OID4VCI §9.1). The token has to grant the credential
/// and to belong to the client that deferred it; an unready transaction answers with
/// itself, a ready one is issued once and then forgotten.
pub fn AuthorizationServer::deferred_credential(
  self : AuthorizationServer,
  token : String,
  transaction_id : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
) -> Result[DeferredOutcome, OAuthError] {
  let grant = match self.live_access_grant(token) {
    Some(grant) => grant
    None =>
      return Err(
        oauth_error("invalid_token", "Invalid or expired access token"),
      )
  }
  if grant.jkt is Some(expected) && dpop_jkt != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching DPoP proof is required"),
    )
  }
  if grant.cert is Some(expected) &&
    self.bound_cert(mtls_cert) != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching client certificate is required"),
    )
  }
  let entry = match (self.store.get)(deferred_key(transaction_id)) {
    Some(record) =>
      match deferred_restore(record) {
        Some(entry) => entry
        None =>
          return Err(oauth_error("invalid_request", "Unknown transaction"))
      }
    None => return Err(oauth_error("invalid_request", "Unknown transaction"))
  }
  guard entry.expires > (self.clock)() else {
    (self.store.delete)(deferred_key(transaction_id))
    return Err(oauth_error("invalid_request", "The transaction has expired"))
  }
  guard entry.client_id == grant.request.client_id &&
    entry.subject == grant.subject else {
    return Err(
      oauth_error("invalid_token", "This token does not own the transaction"),
    )
  }
  let configuration = match self.provider.credential(entry.configuration) {
    Some(configuration) => configuration
    None =>
      return Err(
        oauth_error("invalid_request", "Unknown credential configuration"),
      )
  }
  guard grant.request.scopes.contains(configuration.scope) ||
    authorization_details_grant(
      grant.request.authorization_details,
      configuration.id,
    ) else {
    return Err(
      oauth_error(
        "insufficient_scope", "This token does not grant that credential",
      ),
    )
  }
  guard entry.ready else {
    self.tell("credential.pending")
    return Ok(Pending(deferred_pending(transaction_id)))
  }
  let document = match
    self.issue_credential(
      token,
      { "credential_configuration_id": Json::string(configuration.id) },
      dpop_jkt~,
      mtls_cert~,
      holder=Some(entry.holder),
    ) {
    Ok(document) => document
    Err(error) => return Err(error)
  }
  (self.store.delete)(deferred_key(transaction_id))
  // `issue_credential` already reports `credential.issued`; reporting it here too
  // would count one credential twice.
  Ok(Ready(document))
}
