///|
/// A user record supplied by configuration or an account adapter. `subject` is
/// the stable OIDC subject; `password_hash` is a PBKDF2 record, never a
/// plaintext password. Profile fields are optional and only released for scopes
/// the client was actually granted.
pub(all) struct Account {
  subject : String
  username : String
  password_hash : String
  name : String?
  email : String?
  email_verified : Bool
}

///|
/// Default profile mapper: `openid` yields `sub`, `profile` yields `name`, and
/// `email` yields `email`/`email_verified`. Missing data is omitted rather than
/// filled with placeholder values.
fn profile_claims(
  account : Account,
  scopes : Array[String],
) -> Map[String, Json] {
  let claims : Map[String, Json] = { "sub": Json::string(account.subject) }
  if scopes.contains("profile") {
    if account.name is Some(name) {
      claims["name"] = Json::string(name)
    }
  }
  if scopes.contains("email") {
    if account.email is Some(email) {
      claims["email"] = Json::string(email)
      claims["email_verified"] = Json::boolean(account.email_verified)
    }
  }
  claims
}

///|
/// Account and profile adapter port. The provider itself never reads a user
/// database: a host supplies an `AccountStore`, and every authentication and
/// UserInfo answer goes through it.
pub struct AccountStore {
  priv by_username : Map[String, Account]
  priv by_subject : Map[String, Account]
  priv adapter : AccountAdapter?
}

///|
/// Build a store from adapter records, rejecting duplicate usernames or subjects
/// so a login can never resolve to an ambiguous account.
pub fn AccountStore::new(
  accounts : Array[Account],
) -> Result[AccountStore, ConfigError] {
  let by_username : Map[String, Account] = Map([])
  let by_subject : Map[String, Account] = Map([])
  for account in accounts {
    guard !account.username.is_empty() && !account.subject.is_empty() else {
      return Err(InvalidAccount("empty username or subject"))
    }
    guard !account.password_hash.is_empty() else {
      return Err(InvalidAccount("no password record for " + account.username))
    }
    guard !by_username.contains(account.username) else {
      return Err(InvalidAccount("duplicate username " + account.username))
    }
    guard !by_subject.contains(account.subject) else {
      return Err(InvalidAccount("duplicate subject " + account.subject))
    }
    by_username[account.username] = account
    by_subject[account.subject] = account
  }
  Ok({ by_username, by_subject, adapter: None, })
}

///|
/// Authenticate a username/password pair. Unknown users and wrong passwords are
/// indistinguishable to the caller; the password is verified against the stored
/// PBKDF2 record.
pub fn AccountStore::authenticate(
  self : AccountStore,
  username : String,
  password : String,
) -> Account? {
  match self.adapter {
    Some(adapter) => return (adapter.authenticate)(username, password)
    None => ()
  }
  let account = match self.by_username.get(username) {
    Some(account) => account
    None => return None
  }
  guard verify_password(password, account.password_hash) else { return None }
  Some(account)
}

///|
/// Look up an account by its stable subject.
pub fn AccountStore::account(self : AccountStore, subject : String) -> Account? {
  match self.adapter {
    Some(adapter) => return (adapter.find_account)(subject)
    None => ()
  }
  self.by_subject.get(subject)
}

///|
/// Static demo stores support both account id and login name. An adapter may
/// supply its own CIBA hint resolver when the identifier has another meaning.
pub fn AccountStore::resolve_login_hint(
  self : AccountStore,
  hint : String,
) -> Account? {
  match self.account(hint) {
    Some(account) => Some(account)
    None => self.by_username.get(hint)
  }
}

///|
/// Resolve UserInfo claims for a subject under the granted scopes. An unknown
/// subject yields None, which the server reports as an invalid token rather than
/// inventing profile data.
pub fn AccountStore::claims(
  self : AccountStore,
  subject : String,
  scopes : Array[String],
) -> Map[String, Json]? {
  match self.adapter {
    Some(adapter) => {
      let all = (adapter.claims)(subject)
      return all.map(values => {
        let result : Map[String, Json] = Map([])
        match values.get("sub") {
          Some(value) => result["sub"] = value
          None => ()
        }
        let names = ["name", "email", "email_verified"]
        for name in names {
          if (name == "name" && scopes.contains("profile")) ||
            (name != "name" && scopes.contains("email")) {
            match values.get(name) {
              Some(value) => result[name] = value
              None => ()
            }
          }
        }
        result
      })
    }
    None => ()
  }
  match self.by_subject.get(subject) {
    Some(account) => Some(profile_claims(account, scopes))
    None => None
  }
}

///|
/// Every claim this account can supply, before scope filtering. The provider's
/// `claims` mapping selects which of these a granted scope releases.
pub fn AccountStore::all_claims(
  self : AccountStore,
  subject : String,
) -> Map[String, Json]? {
  match self.adapter {
    Some(adapter) =>
      return (adapter.claims)(subject).map(values => {
        let result : Map[String, Json] = Map([])
        for key, value in values {
          result[key] = value
        }
        result
      })
    None => ()
  }
  match self.by_subject.get(subject) {
    Some(account) => {
      let claims : Map[String, Json] = {
        "sub": Json::string(account.subject),
        "email_verified": Json::boolean(account.email_verified),
      }
      match account.name {
        Some(name) => claims["name"] = Json::string(name)
        None => ()
      }
      match account.email {
        Some(email) => claims["email"] = Json::string(email)
        None => ()
      }
      Some(claims)
    }
    None => None
  }
}

///|
pub fn AccountStore::length(self : AccountStore) -> Int32 {
  match self.adapter {
    Some(adapter) => return (adapter.count)()
    None => ()
  }
  self.by_subject.length()
}

///|
/// Injectable account lookup, authentication and arbitrary claim source. The
/// engine applies Provider.claims and requested-claim masks after this callback;
/// the adapter does not have to materialize every account in configuration.
pub(all) struct AccountAdapter {
  find_account : (String) -> Account?
  authenticate : (String, String) -> Account?
  claims : (String) -> Map[String, Json]?
  count : () -> Int32
  claims_context : ((AccountClaimsContext) -> Map[String, Json]?)?
}

///|
pub(all) struct AccountClaimsContext {
  subject : String
  purpose : String
  client_id : String?
  scopes : Array[String]
  requested : Json?
  rejected : Array[String]
  token : String?
}

///|
pub fn AccountAdapter::new(
  find_account~ : (String) -> Account?,
  authenticate~ : (String, String) -> Account?,
  claims~ : (String) -> Map[String, Json]?,
  count~ : () -> Int32 = () => 0,
  claims_context~ : ((AccountClaimsContext) -> Map[String, Json]?)? = None,
) -> AccountAdapter {
  { find_account, authenticate, claims, count, claims_context, }
}

///|
pub fn AccountStore::resolve_claims(
  self : AccountStore,
  context : AccountClaimsContext,
) -> Map[String, Json]? {
  let result = match self.adapter {
    Some({ claims_context: Some(callback), .. }) => callback(context)
    _ => self.all_claims(context.subject)
  }
  // Never expose the adapter's mutable map directly to claims filtering.
  result.map(values => {
    let copy : Map[String, Json] = Map([])
    for key, value in values {
      copy[key] = value
    }
    copy
  })
}

///|
pub fn AccountStore::from_adapter(adapter : AccountAdapter) -> AccountStore {
  { by_username: Map([]), by_subject: Map([]), adapter: Some(adapter), }
}
