///|
/// The CBOR subset mdoc needs (RFC 8949): integers, byte and text strings, arrays,
/// maps, tags, booleans and null.
///
/// It is written here rather than added as a dependency because a credential only
/// uses this much, and because every byte the encoder emits is covered by the
/// issuer signature: the encoding has to be reviewable next to the code that
/// builds the signing input.
#derive(Eq, Debug)
pub(all) enum Cbor {
  Int(Int64)
  Bytes(Bytes)
  Text(String)
  Array(Array[Cbor])
  Map(Array[(Cbor, Cbor)])
  Tag(Int64, Cbor)
  Bool(Bool)
  Null
}

///|
/// Write one head: the major type plus its argument, in the shortest form.
fn put_head(out : Array[Byte], major : Int32, value : Int64) -> Unit {
  let base = major << 5
  if value < 24L {
    out.push((base + value.to_int()).to_byte())
  } else if value < 256L {
    out.push((base + 24).to_byte())
    out.push(value.to_int().to_byte())
  } else if value < 65536L {
    out.push((base + 25).to_byte())
    out.push((value >> 8).to_int().to_byte())
    out.push(value.to_int().to_byte())
  } else if value < 4294967296L {
    out.push((base + 26).to_byte())
    for shift in [24, 16, 8, 0] {
      out.push((value >> shift).to_int().to_byte())
    }
  } else {
    out.push((base + 27).to_byte())
    for shift in [56, 48, 40, 32, 24, 16, 8, 0] {
      out.push((value >> shift).to_int().to_byte())
    }
  }
}

///|
/// Compare two byte strings the way CBOR's deterministic ordering does: shorter
/// first, then lexicographic. Key encodings of different lengths are rare here, but
/// the tie-break keeps the output stable whatever the insertion order was.
fn compare_bytes(a : BytesView, b : BytesView) -> Int32 {
  let limit = if a.length() < b.length() { a.length() } else { b.length() }
  for i in 0..<limit {
    let left = a[i].to_int()
    let right = b[i].to_int()
    if left != right {
      return left - right
    }
  }
  a.length() - b.length()
}

///|
/// Map entries in written order, so a map's bytes do not depend on the order the
/// caller happened to insert keys.
fn ordered_pairs(pairs : Array[(Cbor, Cbor)]) -> Array[(Cbor, Cbor)] {
  let keyed : Array[(Bytes, (Cbor, Cbor))] = []
  for pair in pairs {
    keyed.push((pair.0.encode(), pair))
  }
  keyed.sort_by((a, b) => compare_bytes(a.0[:], b.0[:]))
  keyed.map(entry => entry.1)
}

///|
fn Cbor::write_into(self : Cbor, out : Array[Byte]) -> Unit {
  match self {
    Int(value) =>
      if value >= 0L {
        put_head(out, 0, value)
      } else {
        put_head(out, 1, -1L - value)
      }
    Bytes(data) => {
      put_head(out, 2, data.length().to_int64())
      for byte in data {
        out.push(byte)
      }
    }
    Text(text) => {
      let encoded = @utf8.encode(text)
      put_head(out, 3, encoded.length().to_int64())
      for byte in encoded {
        out.push(byte)
      }
    }
    Array(items) => {
      put_head(out, 4, items.length().to_int64())
      for item in items {
        item.write_into(out)
      }
    }
    Map(pairs) => {
      put_head(out, 5, pairs.length().to_int64())
      for (key, value) in ordered_pairs(pairs) {
        key.write_into(out)
        value.write_into(out)
      }
    }
    Tag(number, inner) => {
      put_head(out, 6, number)
      inner.write_into(out)
    }
    Bool(value) => if value { out.push(0xF5) } else { out.push(0xF4) }
    Null => out.push(0xF6)
  }
}

///|
/// The canonical bytes of this value.
pub fn Cbor::encode(self : Cbor) -> Bytes {
  let out : Array[Byte] = []
  self.write_into(out)
  Bytes::from_array(out)
}

///|
/// Read one head: major type, argument, and the offset just past it.
fn read_head(
  data : BytesView,
  offset : Int32,
) -> Result[(Int32, Int64, Int32), String] {
  guard offset < data.length() else {
    return Err("the CBOR input ended inside a head")
  }
  let initial = data[offset].to_int()
  let major = initial >> 5
  let additional = initial & 0x1F
  let start = offset + 1
  if additional < 24 {
    return Ok((major, additional.to_int64(), start))
  }
  let size = match additional {
    24 => 1
    25 => 2
    26 => 4
    27 => 8
    _ => return Err("the CBOR input uses a length form this build rejects")
  }
  guard start + size <= data.length() else {
    return Err("the CBOR input ended inside a length")
  }
  let mut value = 0L
  for i in 0..<size {
    value = (value << 8) | data[start + i].to_int64()
  }
  Ok((major, value, start + size))
}

///|
fn decode_at(data : BytesView, offset : Int32) -> Result[(Cbor, Int32), String] {
  let (major, argument, next) = match read_head(data, offset) {
    Ok(head) => head
    Err(error) => return Err(error)
  }
  match major {
    0 => Ok((Int(argument), next))
    1 => Ok((Int(-1L - argument), next))
    2 => {
      let length = argument.to_int()
      guard next + length <= data.length() else {
        return Err("the CBOR input ended inside a byte string")
      }
      Ok((Bytes(data[next:next + length].to_owned()), next + length))
    }
    3 => {
      let length = argument.to_int()
      guard next + length <= data.length() else {
        return Err("the CBOR input ended inside a text string")
      }
      let text = @utf8.decode(data[next:next + length].to_owned()) catch {
        _ => return Err("a CBOR text string is not UTF-8")
      }
      Ok((Text(text), next + length))
    }
    4 => {
      let items : Array[Cbor] = []
      let mut cursor = next
      for _ in 0..<argument.to_int() {
        let (item, after) = match decode_at(data, cursor) {
          Ok(pair) => pair
          Err(error) => return Err(error)
        }
        items.push(item)
        cursor = after
      }
      Ok((Array(items), cursor))
    }
    5 => {
      let pairs : Array[(Cbor, Cbor)] = []
      let mut cursor = next
      for _ in 0..<argument.to_int() {
        let (key, after_key) = match decode_at(data, cursor) {
          Ok(pair) => pair
          Err(error) => return Err(error)
        }
        let (value, after_value) = match decode_at(data, after_key) {
          Ok(pair) => pair
          Err(error) => return Err(error)
        }
        pairs.push((key, value))
        cursor = after_value
      }
      Ok((Map(pairs), cursor))
    }
    6 => {
      let (inner, after) = match decode_at(data, next) {
        Ok(pair) => pair
        Err(error) => return Err(error)
      }
      Ok((Tag(argument, inner), after))
    }
    7 =>
      match argument {
        20L => Ok((Bool(false), next))
        21L => Ok((Bool(true), next))
        22L => Ok((Null, next))
        _ => Err("the CBOR input uses a simple value this build rejects")
      }
    _ => Err("the CBOR input uses a major type this build rejects")
  }
}

///|
/// The first item in `data` and the offset just past it.
pub fn Cbor::decode(data : BytesView) -> Result[(Cbor, Int32), String] {
  decode_at(data, 0)
}

///|
/// A map whose keys are text strings, which is every mdoc map but a COSE_Key.
pub fn Cbor::text_map(pairs : Array[(String, Cbor)]) -> Cbor {
  Map(pairs.map(pair => (Text(pair.0), pair.1)))
}

///|
/// One member of a text-keyed map, or nothing.
pub fn Cbor::field(self : Cbor, name : String) -> Cbor? {
  match self {
    Map(pairs) => {
      let mut found : Cbor? = None
      for (key, value) in pairs {
        match key {
          Text(text) => if text == name { found = Some(value) }
          _ => ()
        }
      }
      found
    }
    _ => None
  }
}

///|
/// A JSON claim as the CBOR value an mdoc element carries.
pub fn cbor_of_json(value : Json) -> Cbor {
  match value {
    String(text) => Text(text)
    Number(number, ..) => Int(number.to_int64())
    True => Bool(true)
    False => Bool(false)
    Null => Null
    Array(items) => Array(items.map(cbor_of_json))
    Object(fields) => {
      let pairs : Array[(Cbor, Cbor)] = []
      for (name, value) in fields {
        pairs.push((Text(name), cbor_of_json(value)))
      }
      Map(pairs)
    }
  }
}
