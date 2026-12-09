///|
/// Namespaced record store, the replaceable persistence port for protocol state.
///
/// Values are JSON documents keyed by an opaque string. The port is deliberately
/// small: `get`, `put`, `delete`, `take` (atomic read-and-remove) and a prefix
/// listing. `take` is the primitive the authorization-code and refresh-token
/// paths need, so a backend can implement "consume exactly once" without the
/// engine racing between a read and a delete.
///
/// The port is synchronous by design: on MoonBit's cooperative runtime a call
/// never suspends, so an implementation can be the in-process memory store, a
/// journal the host flushes, or a cache in front of an external database whose
/// failures are reported by raising from `put`.
pub struct Store {
  get : (String) -> String?
  put : (String, String) -> Unit
  delete : (String) -> Unit
  take : (String) -> String?
  list : (String) -> Array[String]
}

///|
/// A storage failure the host must not ignore: a state change that could not be
/// recorded has to fail the request rather than silently diverge from memory.
pub fn Store::has(self : Store, key : String) -> Bool {
  let value = (self.get)(key)
  value is Some(_)
}

///|
/// Build a namespaced key such as `codes:<random>`. Keeping the namespace in the
/// key lets a single store hold every record kind and lets `list` scan one kind.
pub fn store_key(kind : String, id : String) -> String {
  kind + ":" + id
}

///|
/// Prefix used by `list` for one record kind.
pub fn store_prefix(kind : String) -> String {
  kind + ":"
}

///|
/// A process-local store. It is the backend for tests and for the default
/// single-instance server, whose host persists the snapshot separately.
pub fn memory_store() -> Store {
  let records : Map[String, String] = Map([])
  {
    get: key => records.get(key),
    put: (key, value) => records[key] = value,
    delete: key => records.remove(key),
    take: key => {
      let value = records.get(key)
      records.remove(key)
      value
    },
    list: kind => {
      let prefix = store_prefix(kind)
      let keys : Array[String] = []
      for key, _ in records {
        if key.has_prefix(prefix) {
          keys.push(key)
        }
      }
      keys.sort()
      keys
    },
  }
}

///|
/// Remove every record of one kind. Used by maintenance paths and tests.
pub fn Store::clear(self : Store, kind : String) -> Unit {
  for key in (self.list)(kind) {
    (self.delete)(key)
  }
}

///|
/// Number of records of one kind.
pub fn Store::count(self : Store, kind : String) -> Int32 {
  (self.list)(kind).length()
}
