///|
/// The host's external fetch boundary. The adapter returns bytes and response
/// headers; status, body limits and parsing remain under the provider's control.
pub(all) struct FetchRequest {
  url : String
  http_method : String
  headers : Map[String, String]
  body : Bytes
  purpose : String
  client_id : String?
  redirect : String
  timeout_ms : Int32
  max_response_bytes : Int32
}

///|
pub(all) struct FetchResponse {
  status : Int32
  headers : Map[String, String]
  body : Bytes
}

///|
pub type FetchAdapter = async (FetchRequest) -> Result[FetchResponse, String]

///|
pub fn Provider::fetch_adapter(self : Provider) -> FetchAdapter? {
  self.fetch_adapter
}
