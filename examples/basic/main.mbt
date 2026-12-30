///|
/// Run from the repository root: moon run examples/basic --target native
async fn main {
  let text = @fs.read_text("config/demo.json")
  let config = match @oidc.load_config(text, Some("http://127.0.0.1:3000")) {
    Ok(config) => config
    Err(error) => abort(error.message())
  }
  let provider = config.provider()
  println("issuer: " + provider.issuer())
  println("clients: " + provider.client_ids().join(", "))
  println("accounts: " + config.accounts().length().to_string())
}
