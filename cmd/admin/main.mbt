///|
/// Small account/configuration utility. It never prints or stores plaintext
/// passwords: the password is read from MOON_OIDC_PASSWORD and only the PBKDF2
/// record is written to standard output.
fn usage() -> Unit {
  let text =
    #|MoonOIDC admin
    #|
    #|  hash-password            Read MOON_OIDC_PASSWORD and print a PBKDF2 record.
    #|                           Optional MOON_OIDC_PASSWORD_ITERATIONS.
    #|  check-config <path>      Validate a configuration file and summarize it.
  println(text)
}

///|
fn hash_password_command() -> Unit {
  let password = match @env.get_env_var("MOON_OIDC_PASSWORD") {
    Some(password) if !password.is_empty() => password
    _ => abort("MOON_OIDC_PASSWORD is required and must not be empty")
  }
  let iterations = match @env.get_env_var("MOON_OIDC_PASSWORD_ITERATIONS") {
    Some(value) =>
      @string.from_str(value) catch {
        _ => abort("MOON_OIDC_PASSWORD_ITERATIONS must be an integer")
      }
    None => @oidc.password_iterations
  }
  let salt = match @env.rand(@oidc.password_salt_bytes) {
    Some(bytes) => bytes
    None => abort("OS entropy is unavailable")
  }
  println(@oidc.hash_password(password, salt, iterations~))
}

///|
async fn load(path : String) -> @oidc.AppConfig {
  let text = @fs.read_text(path) catch { _ => abort("cannot read " + path) }
  // A host may derive the issuer from its listen address, so validation here
  // accepts an override instead of requiring it in the file.
  let issuer_override = match @env.get_env_var("MOON_OIDC_ISSUER") {
    Some(issuer) => Some(issuer)
    None => Some("http://127.0.0.1:3000")
  }
  match @oidc.load_config(text, issuer_override) {
    Ok(config) => config
    Err(error) => abort(error.message())
  }
}

///|
async fn check_config_command(path : String) -> Unit {
  let config = load(path)
  let provider = config.provider()
  println("configuration valid")
  println("  issuer:   " + provider.issuer())
  println("  clients:  " + provider.client_ids().join(", "))
  println("  accounts: " + config.accounts().length().to_string())
}

///|
async fn main {
  let args = @env.args()
  match args[1:] {
    ["hash-password", ..] => hash_password_command()
    ["check-config", path, ..] => check_config_command(path)
    _ => usage()
  }
}
