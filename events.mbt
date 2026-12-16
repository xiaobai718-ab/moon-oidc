///|
/// Counting named protocol events, and the two renderings an operator needs: a JSON
/// snapshot for an admin endpoint and Prometheus text for a scrape.
///
/// The engine reports events through the `observe` port; this type is the thing a
/// host usually passes it. Counting is deliberately the whole model — a metric
/// without a name an operator recognises is noise, and a name without a decision
/// behind it is worse.
pub struct EventCounter {
  priv counts : Map[String, Int64]
}

///|
pub fn EventCounter::new() -> EventCounter {
  { counts: Map([]), }
}

///|
pub fn EventCounter::record(self : EventCounter, event : String) -> Unit {
  let current = match self.counts.get(event) {
    Some(value) => value
    None => 0L
  }
  self.counts[event] = current + 1L
}

///|
pub fn EventCounter::count(self : EventCounter, event : String) -> Int64 {
  match self.counts.get(event) {
    Some(value) => value
    None => 0L
  }
}

///|
pub fn EventCounter::total(self : EventCounter) -> Int64 {
  let mut sum = 0L
  for (_, value) in self.counts {
    sum += value
  }
  sum
}

///|
/// Every counted event, as a JSON object.
pub fn EventCounter::snapshot(self : EventCounter) -> Json {
  let entries : Map[String, Json] = Map([])
  for (event, value) in self.counts {
    entries[event] = Json::number(value.to_double())
  }
  Json::object(entries)
}

///|
/// Prometheus text exposition (format 0.0.4). One counter family with an `event`
/// label, so a scrape needs no per-event configuration, and a missing event simply
/// has no series until it happens.
pub fn EventCounter::prometheus(self : EventCounter) -> String {
  let names : Array[String] = []
  for (event, _) in self.counts {
    names.push(event)
  }
  names.sort()
  let out = StringBuilder()
  out.write_string(
    "# HELP moon_oidc_events_total Protocol events reported by the authorization server.\n",
  )
  out.write_string("# TYPE moon_oidc_events_total counter\n")
  for name in names {
    out.write_string(
      "moon_oidc_events_total{event=\"" +
      name +
      "\"} " +
      self.count(name).to_string() +
      "\n",
    )
  }
  out.to_string()
}

///|
/// A listener registered through `Provider::on`. It receives the event's
/// payload as a JSON object.
pub type EventListener = (Json) -> Unit
