///|
/// Interaction policy: which user interaction an authorization request needs, and why.
///
/// Upstream makes this a policy object so a deployment can add its own checks — an
/// `acr` requirement, a second factor, a different prompt name — without forking the
/// authorization endpoint. The same idea here: the rules OIDC Core 3.1.2.1 asks for are
/// the default set of checks, and a host may replace or extend them. A check only
/// decides; it never mutates the request or the session.

///|
/// Why an interaction with the user is needed. A check that applies contributes one of
/// these; the collected reasons are what the host renders and what `/authorize` reports
/// when `prompt=none` leaves no way to ask.
pub(all) enum InteractionReason {
  NoSession
  LoginRequired
  MaxAgeExceeded
  AcrRequired
  ConsentRequired
}

///|
pub fn InteractionReason::name(self : InteractionReason) -> String {
  match self {
    NoSession => "no_session"
    LoginRequired => "login_required"
    MaxAgeExceeded => "max_age"
    AcrRequired => "acr_required"
    ConsentRequired => "consent_required"
  }
}

///|
/// Whether this reason means the user has to authenticate again, as opposed to only
/// deciding about consent.
pub fn InteractionReason::needs_login(self : InteractionReason) -> Bool {
  match self {
    NoSession | LoginRequired | MaxAgeExceeded | AcrRequired => true
    ConsentRequired => false
  }
}

///|
/// Everything a check may look at: the validated request, the browser session (if the
/// request carried one), whether the stored consent already covers the request, and the
/// clock. It is a snapshot, not the engine.
pub(all) struct InteractionContext {
  client_id : String
  scopes : Array[String]
  prompts : Array[String]
  max_age : Int64?
  session : Session?
  /// Whether the stored consent for this subject and client covers these scopes.
  consented : Bool
  now : Int64
  /// The ACR and the raw claims parameter of the request, when present.
  acr : String?
  claims : String?
}

///|
/// One named check. `applies` returns the reason when an interaction is required, and
/// `None` when this rule is satisfied and the request may proceed without one.
pub struct InteractionCheck {
  name : String
  applies : (InteractionContext) -> InteractionReason?
}

///|
pub fn InteractionCheck::name(self : InteractionCheck) -> String {
  self.name
}

///|
/// The checks this server has always applied: someone has to be signed in, `prompt=login`
/// and `prompt=select_account` mean that sign-in cannot be reused, an elapsed `max_age`
/// has the same effect, and a stored consent stands only when `prompt=consent` does not
/// ask for a fresh decision (OIDC Core 3.1.2.1).
pub fn default_interaction_checks() -> Array[InteractionCheck] {
  [
    {
      name: "no_session",
      applies: context => {
        match context.session {
          None => Some(NoSession)
          Some(_) => None
        }
      },
    },
    {
      name: "login_required",
      applies: context => {
        if context.prompts.contains("login") ||
          context.prompts.contains("select_account") {
          Some(LoginRequired)
        } else {
          None
        }
      },
    },
    {
      name: "max_age",
      applies: context => {
        match (context.session, context.max_age) {
          (Some(session), Some(max_age)) =>
            if auth_too_old(session.auth_time, Some(max_age), context.now) {
              Some(MaxAgeExceeded)
            } else {
              None
            }
          _ => None
        }
      },
    },
    {
      name: "consent_required",
      applies: context => {
        if context.prompts.contains("consent") || !context.consented {
          Some(ConsentRequired)
        } else {
          None
        }
      },
    },
    {
      name: "essential_acr",
      applies: context => {
        if acr_requirement_unsatisfied(context.claims, context.acr) {
          Some(AcrRequired)
        } else {
          None
        }
      },
    },
  ]
}

///|
/// Whether the request's claims parameter requires an essential `acr` value that
/// the current session does not satisfy (upstream login prompt checks
/// `essential_acr` and `essential_acrs`).
fn acr_requirement_unsatisfied(claims : String?, acr : String?) -> Bool {
  guard claims is Some(raw) else { return false }
  let parsed = match parse_claims_parameter(raw) {
    Ok(parsed) => parsed
    Err(_) => return false
  }
  for claim in parsed.id_token {
    if claim.name == "acr" && claim.essential {
      if !claim.values.is_empty() {
        let matched = match acr {
          Some(current) =>
            claim.values.any(value => {
              match value {
                String(expected) => expected == current
                _ => false
              }
            })
          None => false
        }
        if !matched {
          return true
        }
      } else {
        match claim.value {
          Some(expected) => {
            let matched = match (expected, acr) {
              (String(value), Some(current)) => value == current
              _ => false
            }
            if !matched {
              return true
            }
          }
          None => if acr is None { return true }
        }
      }
    }
  }
  false
}

///|
/// What the policy decided: the names of the checks that applied, in order, and the
/// reasons behind them. The names are what a host renders (a deployment's own check says
/// `mfa`, not `login_required`); the reasons are what routes the request.
pub(all) struct InteractionDecision {
  names : Array[String]
  reasons : Array[InteractionReason]
}

///|
/// Run the checks in order and collect every one that applied. A check that applies does
/// not stop the others, so a host can say "log in again **and** approve these scopes"
/// instead of making the user discover the second requirement afterwards.
pub fn evaluate_interaction(
  checks : Array[InteractionCheck],
  context : InteractionContext,
) -> InteractionDecision {
  let names : Array[String] = []
  let reasons : Array[InteractionReason] = []
  for check in checks {
    match (check.applies)(context) {
      Some(reason) => {
        names.push(check.name)
        reasons.push(reason)
      }
      None => ()
    }
  }
  { names, reasons, }
}

///|
/// Whether the collected reasons include one that demands authentication.
pub fn reasons_need_login(reasons : Array[InteractionReason]) -> Bool {
  reasons.any(reason => reason.needs_login())
}

///|
/// Whether the collected reasons include one that demands a consent decision.
pub fn reasons_need_consent(reasons : Array[InteractionReason]) -> Bool {
  reasons.any(reason => reason is ConsentRequired)
}

///|
/// Upstream `interactions.policy`: a list of Prompts, each with a name, whether the
/// request may ask for it, and its own checks. A deployment groups checks this way so a
/// prompt's failure reports that prompt's OAuth error (`login_required`,
/// `consent_required`, ...) instead of a generic one, and so it can register a prompt of
/// its own (`mfa`) with its own checks.
pub struct InteractionPrompt {
  name : String
  /// Whether `prompt=<name>` may request this prompt directly.
  requestable : Bool
  checks : Array[InteractionCheck]
}

///|
pub fn InteractionPrompt::new(
  name : String,
  checks : Array[InteractionCheck],
  requestable~ : Bool = false,
) -> InteractionPrompt {
  { name, requestable, checks, }
}

///|
/// The OAuth error a failed prompt reports, as upstream `Prompt` derives it: `none` is
/// special and cannot be registered, `login`/`consent` report their own error,
/// `select_account` reports account selection, anything else is `interaction_required`.
pub fn InteractionPrompt::error(self : InteractionPrompt) -> String {
  match self.name {
    "login" => "login_required"
    "consent" => "consent_required"
    "select_account" => "account_selection_required"
    _ => "interaction_required"
  }
}

///|
/// Upstream's default policy: one `login` prompt carrying the sign-in checks and one
/// `consent` prompt carrying the consent checks, both requestable. The same checks the
/// flat default set uses, only grouped.
pub fn default_interaction_policy() -> Array[InteractionPrompt] {
  let checks = default_interaction_checks()
  let login_checks : Array[InteractionCheck] = []
  let consent_checks : Array[InteractionCheck] = []
  for check in checks {
    match check.name {
      "no_session" | "login_required" | "max_age" | "essential_acr" =>
        login_checks.push(check)
      "consent_required" => consent_checks.push(check)
      _ => login_checks.push(check)
    }
  }
  [
    InteractionPrompt::new("login", login_checks, requestable=true),
    InteractionPrompt::new("consent", consent_checks, requestable=true),
  ]
}

///|
/// What a structured policy decided: which prompt failed, its error, and every check
/// that applied across the whole policy (upstream reports the first failing prompt, but
/// keeps the per-prompt check names available to the host).
pub(all) struct PolicyDecision {
  /// The name of the first prompt whose checks applied, or None when nothing did.
  prompt : String?
  /// That prompt's OAuth error, empty when no prompt failed.
  error : String
  /// Every check name that applied, in policy order.
  names : Array[String]
  /// Every reason behind them.
  reasons : Array[InteractionReason]
}

///|
/// Evaluate a structured policy. Prompts are consulted in order; the first one with an
/// applying check decides the error, and every applying check across the policy is
/// collected so the host can show all of them.
pub fn evaluate_policy(
  policy : Array[InteractionPrompt],
  context : InteractionContext,
) -> PolicyDecision {
  let names : Array[String] = []
  let reasons : Array[InteractionReason] = []
  let mut prompt : String? = None
  let mut error = ""
  for entry in policy {
    // A requestable prompt fails when the request asked for it and its checks still
    // apply (upstream prepends a `<name>_prompt` check for requestable prompts).
    let requested = entry.requestable && context.prompts.contains(entry.name)
    let decision = evaluate_interaction(entry.checks, context)
    let applies = !decision.reasons.is_empty() || requested
    if applies && prompt is None {
      prompt = Some(entry.name)
      error = entry.error()
    }
    for name in decision.names {
      names.push(name)
    }
    for reason in decision.reasons {
      reasons.push(reason)
    }
  }
  { prompt, error, names, reasons, }
}
