///|
/// Authentication uses the outer request. Protocol parameters come exclusively
/// from the verified Request Object when one is present.
fn ciba_request_form(
  provider : @oidc.Provider,
  client : @oidc.Client,
  outer : Form,
  now : Int64,
) -> Result[Form, @oidc.OAuthError] {
  let jwt = match outer.get("request") {
    Some(jwt) => jwt
    None if client.ciba.request_signing_alg is Some(_) =>
      return Err(@oidc.OAuthError::{
        error: "invalid_request",
        error_description: "Request Object must be used by this client",
      })
    None => return Ok(outer)
  }
  let payload = match provider.ciba_request_object(client, jwt, now) {
    Ok(payload) => payload
    Err(error) => return Err(error)
  }
  guard payload is Object(claims) else {
    return Err(@oidc.OAuthError::{
      error: "invalid_request",
      error_description: "Invalid Request Object",
    })
  }
  let form = empty_form()
  for (key, value) in claims {
    if ![
        "client_id", "scope", "login_hint", "login_hint_token", "id_token_hint",
        "binding_message", "request_context", "user_code", "requested_expiry", "client_notification_token",
        "resource",
      ].contains(key) {
      continue
    }
    if key == "resource" {
      match value {
        String(resource) => form.resources.push(resource)
        Array(resources) =>
          for resource in resources {
            guard resource is String(resource) else {
              return Err(@oidc.OAuthError::{
                error: "invalid_request",
                error_description: "resource must contain strings",
              })
            }
            form.resources.push(resource)
          }
        _ =>
          return Err(@oidc.OAuthError::{
            error: "invalid_request",
            error_description: "Invalid resource parameter",
          })
      }
    } else {
      if value is Array(_) {
        return Err(@oidc.OAuthError::{
          error: "invalid_request",
          error_description: "Request Object contains a duplicate parameter",
        })
      }
      form.values[key] = match value {
        String(text) => text
        _ => value.stringify()
      }
    }
  }
  Ok(form)
}
