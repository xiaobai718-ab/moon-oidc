///|
/// Host policy for draft-03 Client ID Metadata Documents. allowClient runs on
/// every lookup, including cache hits; allowFetch runs only on a cache miss.
pub struct MetadataDocumentPolicy {
  priv min_duration : Int64
  priv max_duration : Int64
  priv allow_fetch : (String) -> Bool
  priv allow_client : (Client) -> Bool
  priv clock : () -> Int64
}

///|
pub fn MetadataDocumentPolicy::default() -> MetadataDocumentPolicy {
  {
    min_duration: 30L,
    max_duration: 86400L,
    allow_fetch: _ => true,
    allow_client: _ => true,
    clock: () => (@env.now() / 1000).reinterpret_as_int64(),
  }
}

///|
pub fn MetadataDocumentPolicy::new(
  min_duration~ : Int64 = 30L,
  max_duration~ : Int64 = 86400L,
  allow_fetch~ : (String) -> Bool = _ => true,
  allow_client~ : (Client) -> Bool = _ => true,
  clock~ : () -> Int64 = () => (@env.now() / 1000).reinterpret_as_int64(),
) -> Result[MetadataDocumentPolicy, String] {
  guard min_duration >= 0L && max_duration >= min_duration else {
    return Err(
      "clientIdMetadataDocument.cacheDuration requires 0 <= min <= max",
    )
  }
  Ok({ min_duration, max_duration, allow_fetch, allow_client, clock, })
}

///|
priv struct MetadataCacheEntry {
  client : Client
  expires : Int64
}

///|
/// The reference's two-generation LRU: at most 199 live entries for maxSize=100.
/// Promotion preserves the original expiry instead of extending cache lifetime.
pub struct MetadataDocumentCache {
  priv policy : MetadataDocumentPolicy
  priv mut recent : Map[String, MetadataCacheEntry]
  priv mut stale : Map[String, MetadataCacheEntry]
}

///|
pub fn MetadataDocumentCache::new(
  policy : MetadataDocumentPolicy,
) -> MetadataDocumentCache {
  { policy, recent: Map([]), stale: Map([]), }
}

///|
fn MetadataDocumentCache::insert(
  self : MetadataDocumentCache,
  id : String,
  entry : MetadataCacheEntry,
) -> Unit {
  self.recent[id] = entry
  if self.recent.length() >= 100 {
    self.stale = self.recent
    self.recent = Map([])
  }
}

///|
pub fn MetadataDocumentCache::get(
  self : MetadataDocumentCache,
  id : String,
) -> Client? {
  let entry = match self.recent.get(id) {
    Some(entry) => entry
    None =>
      match self.stale.get(id) {
        Some(entry) => {
          self.stale.remove(id)
          if entry.expires <= (self.policy.clock)() {
            return None
          }
          self.insert(id, entry)
          entry
        }
        None => return None
      }
  }
  if entry.expires <= (self.policy.clock)() {
    self.recent.remove(id)
    self.stale.remove(id)
    return None
  }
  if !(self.policy.allow_client)(entry.client) {
    return None
  }
  Some(entry.client)
}

///|
fn cache_decimal(value : StringView) -> Int64? {
  if value.is_empty() {
    return None
  }
  let mut out = 0L
  for c in value.iter() {
    if c < '0' || c > '9' {
      return None
    }
    // Values larger than this already exceed any useful HTTP cache lifetime.
    if out > 100000000000L {
      return Some(1000000000000L)
    }
    out = out * 10L + (c.to_int() - '0'.to_int()).to_int64()
  }
  Some(out)
}

///|
/// IMF-fixdate, the HTTP date format emitted by compliant metadata servers.
pub fn metadata_http_expiry(value : String) -> Int64? {
  let p = value.split(" ").filter(x => !x.is_empty()).collect()
  guard p.length() == 6 && p[5] == "GMT" else { return None }
  let months = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
    "Dec",
  ]
  let mut month = 0L
  for i in 0..<12 {
    if p[2] == months[i] {
      month = (i + 1).to_int64()
    }
  }
  let time = p[4].split(":").collect()
  guard month > 0L && time.length() == 3 else { return None }
  let year = cache_decimal(p[3]).unwrap_or(-1L)
  let day = cache_decimal(p[1]).unwrap_or(-1L)
  let hour = cache_decimal(time[0]).unwrap_or(-1L)
  let minute = cache_decimal(time[1]).unwrap_or(-1L)
  let second = cache_decimal(time[2]).unwrap_or(-1L)
  guard year >= 1601L &&
    year <= 9999L &&
    day >= 1L &&
    day <= 31L &&
    hour >= 0L &&
    hour < 24L &&
    minute >= 0L &&
    minute < 60L &&
    second >= 0L &&
    second < 60L else {
    return None
  }
  let y = year - (if month <= 2L { 1L } else { 0L })
  let era = y / 400L
  let yoe = y - era * 400L
  let m = month + (if month > 2L { -3L } else { 9L })
  let doy = (153L * m + 2L) / 5L + day - 1L
  let days = era * 146097L + yoe * 365L + yoe / 4L - yoe / 100L + doy - 719468L
  Some(days * 86400L + hour * 3600L + minute * 60L + second)
}

///|
pub fn MetadataDocumentCache::put(
  self : MetadataDocumentCache,
  client : Client,
  cache_control~ : String? = None,
  expires~ : String? = None,
) -> Unit {
  let now = (self.policy.clock)()
  let mut duration : Int64? = None
  match cache_control {
    Some(header) =>
      for part in header.to_lower().split(",") {
        let pieces = part.split("=").collect()
        if pieces.length() == 2 && pieces[0].trim() == "max-age" {
          duration = cache_decimal(pieces[1].trim())
          if duration is Some(_) {
            break
          }
        }
      }
    None => ()
  }
  if duration is None {
    match expires {
      Some(value) =>
        match metadata_http_expiry(value) {
          Some(when) => duration = Some(when - now)
          None => ()
        }
      None => ()
    }
  }
  let seconds = duration
    .unwrap_or(self.policy.min_duration)
    .max(self.policy.min_duration)
    .min(self.policy.max_duration)
  let entry = { client, expires: now + seconds, }
  if self.recent.contains(client.client_id) {
    self.recent[client.client_id] = entry
  } else {
    self.insert(client.client_id, entry)
  }
}

///|
pub fn Provider::metadata_document_fetch_allowed(
  self : Provider,
  id : String,
) -> Bool {
  self.features().client_id_metadata_document() &&
  id != self.issuer &&
  is_valid_client_id_url(id) &&
  (self.metadata_document_cache.policy.allow_fetch)(id)
}

///|
pub fn Provider::cache_metadata_document_client(
  self : Provider,
  client : Client,
  cache_control~ : String? = None,
  expires~ : String? = None,
) -> Unit {
  self.metadata_document_cache.put(client, cache_control~, expires~)
}
