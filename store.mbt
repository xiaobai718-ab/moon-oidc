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
/// journal the host flushes, or a cache in front of an external database.
pub struct Store {
  get : (String) -> Json?
  put : (String, Json) -> Unit
  delete : (String) -> Unit
  take : (String) -> Json?
  list : (String) -> Array[String]
}

///|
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
  let records : Map[String, Json] = Map([])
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
/// Remove every record of one kind. Used by restoration and tests.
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

///|
/// One mutation, in the order it happened.
pub(all) enum JournalOp {
  Put(String, Json)
  Delete(String)
}

///|
/// The mutations a journal store recorded but a host has not persisted yet.
pub struct Journal {
  priv mut ops : Array[JournalOp]
}

///|
/// Hand the recorded mutations to the host and forget them. The log is the
/// durability boundary: replay it into another store (or an external database) and
/// only then drop it.
pub fn Journal::drain(self : Journal) -> Array[JournalOp] {
  let taken = self.ops
  self.ops = []
  taken
}

///|
pub fn Journal::length(self : Journal) -> Int32 {
  self.ops.length()
}

///|
pub fn Journal::is_empty(self : Journal) -> Bool {
  self.ops.is_empty()
}

///|
/// Replay mutations into any store. This is what a host does with a drained journal,
/// and it is how a test checks that a journal plus a replay equals the state the
/// engine built.
pub fn apply_journal(store : Store, ops : Array[JournalOp]) -> Unit {
  for op in ops {
    match op {
      Put(key, value) => (store.put)(key, value)
      Delete(key) => (store.delete)(key)
    }
  }
}

///|
/// A store that also logs every mutation.
///
/// This is the adapter for a host that persists *changes* rather than a whole
/// snapshot: drain the journal, write it where it belongs (a file, a queue, a
/// database), and the engine never has to know how durability works. Replaying a
/// journal into a fresh store reproduces the state exactly, including deletions.
pub fn journal_store() -> (Store, Journal) {
  let records : Map[String, Json] = Map([])
  let journal : Journal = { ops: [], }
  let store : Store = {
    get: key => records.get(key),
    put: (key, value) => {
      records[key] = value
      journal.ops.push(Put(key, value))
    },
    delete: key => {
      records.remove(key)
      journal.ops.push(Delete(key))
    },
    take: key => {
      let value = records.get(key)
      if value is Some(_) {
        records.remove(key)
        journal.ops.push(Delete(key))
      }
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
  (store, journal)
}

///|
/// A cache in front of another store: reads fall through and fill the front, writes
/// go to both, deletions remove from both.
///
/// This is the shape a deployment uses when the durable store is remote and slow —
/// the engine still sees one synchronous `Store`, and the front can be as small as a
/// map. It is also the test that the port composes: any backend works underneath,
/// including a journal the host flushes.
pub fn cached_store(front : Store, back : Store) -> Store {
  {
    get: key => {
      match (front.get)(key) {
        Some(value) => Some(value)
        None =>
          match (back.get)(key) {
            Some(value) => {
              (front.put)(key, value)
              Some(value)
            }
            None => None
          }
      }
    },
    put: (key, value) => {
      (front.put)(key, value)
      (back.put)(key, value)
    },
    delete: key => {
      (front.delete)(key)
      (back.delete)(key)
    },
    take: key => {
      match (front.take)(key) {
        Some(value) => {
          (back.delete)(key)
          Some(value)
        }
        None => (back.take)(key)
      }
    },
    list: kind => {
      let keys : Array[String] = (front.list)(kind)
      for key in (back.list)(kind) {
        if !keys.contains(key) {
          keys.push(key)
        }
      }
      keys.sort()
      keys
    },
  }
}
