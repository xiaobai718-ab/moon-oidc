///|
fn interaction_result_json(result : InteractionResult) -> Json {
  let fields : Map[String, Json] = Map([])
  if result.subject is Some(value) {
    fields["subject"] = Json::string(value)
  }
  if result.consent is Some(value) {
    fields["consent"] = Json::boolean(value)
  }
  if result.acr is Some(value) {
    fields["acr"] = Json::string(value)
  }
  fields["amr"] = Json::array(result.amr.map(Json::string))
  if result.error is Some(value) {
    fields["error"] = Json::string(value)
  }
  if result.error_description is Some(value) {
    fields["error_description"] = Json::string(value)
  }
  if result.login is Some(login) {
    let values : Map[String, Json] = {
      "accountId": Json::string(login.account_id),
      "remember": Json::boolean(login.remember),
      "amr": Json::array(login.amr.map(Json::string)),
    }
    if login.acr is Some(acr) {
      values["acr"] = Json::string(acr)
    }
    if login.ts is Some(ts) {
      values["ts"] = Json::number(ts.to_double())
    }
    fields["login"] = Json::object(values)
  }
  if result.consent_result is Some(consent) {
    let values : Map[String, Json] = Map([])
    if consent.grant_id is Some(id) {
      values["grantId"] = Json::string(id)
    }
    fields["consent_result"] = Json::object(values)
  }
  Json::object(fields)
}

///|
fn interaction_result_restore(json : Json) -> InteractionResult? {
  guard json is Object(fields) else { return None }
  let subject = match optional_string(fields, "subject") {
    Ok(value) => value
    Err(_) => return None
  }
  let acr = match optional_string(fields, "acr") {
    Ok(value) => value
    Err(_) => return None
  }
  let error = match optional_string(fields, "error") {
    Ok(value) => value
    Err(_) => return None
  }
  let error_description = match optional_string(fields, "error_description") {
    Ok(value) => value
    Err(_) => return None
  }
  let amr = match read_optional_string_array(json, "amr") {
    Ok(value) => value.unwrap_or([])
    Err(_) => return None
  }
  let consent = match fields.get("consent") {
    None => None
    Some(True) => Some(true)
    Some(False) => Some(false)
    _ => return None
  }
  let login = match fields.get("login") {
    None => None
    Some(Object(values)) => {
      let account_id = match values.get("accountId") {
        Some(String(id)) if !id.is_empty() => id
        _ => return None
      }
      let remember = match require_bool(values, "remember", default=true) {
        Ok(value) => value
        Err(_) => return None
      }
      let acr = match optional_string(values, "acr") {
        Ok(value) => value
        Err(_) => return None
      }
      let amr = match read_optional_string_array(Json::object(values), "amr") {
        Ok(value) => value.unwrap_or([])
        Err(_) => return None
      }
      let ts = match values.get("ts") {
        None => None
        Some(Number(n, ..)) if n == n.round() && n >= 0.0 => Some(n.to_int64())
        _ => return None
      }
      Some(InteractionLogin::new(account_id, remember~, acr~, amr~, ts~))
    }
    _ => return None
  }
  let consent_result = match fields.get("consent_result") {
    None => None
    Some(Object(values)) =>
      match optional_string(values, "grantId") {
        Ok(grant_id) => Some(InteractionConsent::new(grant_id~))
        Err(_) => return None
      }
    _ => return None
  }
  Some({
    login,
    consent_result,
    subject,
    consent,
    acr,
    amr,
    error,
    error_description,
  })
}

///|
fn interaction_entry(id : String, item : Interaction) -> Json {
  let request = grant_snapshot({
    request: item.request,
    subject: "",
    auth_time: 0L,
    acr: None,
    amr: [],
    expires: item.expires,
    sid: item.session,
    jkt: None,
    cert: None,
    act: None,
  })
  let fields : Map[String, Json] = {
    "id": Json::string(id),
    "browser": Json::string(item.browser),
    "expires": Json::number(item.expires.to_double()),
    "attempts": Json::number(item.attempts.to_double()),
    "request": request,
    "response_type": Json::string(item.request.response_type),
    "response_mode": Json::string(item.request.response_mode),
    "reasons": Json::array(item.reasons.map(Json::string)),
    "result": interaction_result_json(item.result),
  }
  if item.request.state is Some(state) {
    fields["state"] = Json::string(state)
  }
  if item.grant_id is Some(id) {
    fields["grantId"] = Json::string(id)
  }
  Json::object(fields)
}

///|
fn interaction_restore(record : Json) -> (String, Interaction)? {
  guard record
    is {
      "id": String(id),
      "browser": String(browser),
      "expires": Number(expires, ..),
      "attempts": Number(attempts, ..),
      "request": request,
      "response_type": String(response_type),
      "response_mode": String(response_mode),
      "result": result,
      ..
    } &&
    attempts >= 0.0 &&
    attempts == attempts.round() &&
    expires == expires.round() else {
    return None
  }
  guard grant_restore(request) is Some(grant) &&
    interaction_result_restore(result) is Some(result) else {
    return None
  }
  guard record is Object(fields) else { return None }
  let reasons = match read_optional_string_array(record, "reasons") {
    Ok(Some(values)) => values
    _ => return None
  }
  let state = match optional_string(fields, "state") {
    Ok(value) => value
    Err(_) => return None
  }
  let grant_id = match optional_string(fields, "grantId") {
    Ok(value) => value
    Err(_) => return None
  }
  Some(
    (
      id,
      {
        request: { ..grant.request, response_type, response_mode, state, },
        grant_id,
        browser,
        expires: expires.to_int64(),
        attempts: attempts.to_int(),
        session: grant.sid,
        reasons,
        result,
      },
    ),
  )
}

///|
fn AuthorizationServer::save_interaction(
  self : AuthorizationServer,
  id : String,
) -> Unit {
  if self.pending.get(id) is Some(item) {
    (self.store.put)(store_key("interaction", id), interaction_entry(id, item))
    self.tell("interaction.saved", data={
      "client_id": Json::string(item.request.client_id),
      "interaction_id": Json::string(id),
    })
  }
}

///|
fn AuthorizationServer::lookup_interaction(
  self : AuthorizationServer,
  id : String,
) -> Interaction? {
  match (self.store.get)(store_key("interaction", id)) {
    Some(record) =>
      match interaction_restore(record) {
        Some((stored_id, item)) if stored_id == id => {
          self.pending[id] = item
          Some(item)
        }
        _ => None
      }
    None => None
  }
}

///|
fn AuthorizationServer::remove_interaction(
  self : AuthorizationServer,
  id : String,
) -> Unit {
  if (self.store.get)(store_key("interaction", id)) is Some(record) &&
    interaction_restore(record) is Some((_, item)) {
    self.tell("interaction.destroyed", data={
      "client_id": Json::string(item.request.client_id),
      "interaction_id": Json::string(id),
    })
  }
  self.pending.remove(id)
  (self.store.delete)(store_key("interaction", id))
}
