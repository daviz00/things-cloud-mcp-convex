//! Small shared helpers: UTC calendar arithmetic, JSON numbers written the way
//! JavaScript writes them, and a map that remembers insertion order.

use hashbrown::HashMap;
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Number, Value};
use std::time::{SystemTime, UNIX_EPOCH};

pub type Id = compact_str::CompactString;

// ---------------------------------------------------------------------------
// Clock and calendar (UTC)
// ---------------------------------------------------------------------------

/// Lets a test fix the clock for its thread.
#[cfg(test)]
pub mod clock {
    use std::cell::Cell;
    thread_local!(pub static FIXED_MS: Cell<Option<i64>> = const { Cell::new(None) });
}

pub fn now_ms() -> i64 {
    #[cfg(test)]
    if let Some(ms) = clock::FIXED_MS.get() {
        return ms;
    }
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// Unix seconds with millisecond precision.
pub fn now_ts() -> f64 {
    now_ms() as f64 / 1000.0
}

pub fn now_sec() -> i64 {
    now_ms() / 1000
}

/// A calendar date. `m` is 1-12, `wd` is 0 (Sunday) to 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ymd {
    pub y: i64,
    pub m: i64,
    pub d: i64,
    pub wd: i64,
}

const DAY_MS: i64 = 86_400_000;

/// Days since 1970-01-01. `m` and `d` may be out of range; they carry over, as
/// in Go's `AddDate` and JavaScript's `setUTCFullYear`.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y + (m - 1).div_euclid(12);
    let m = (m - 1).rem_euclid(12) + 1;
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468 + d - 1
}

fn civil_from_days(days: i64) -> Ymd {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Ymd { y, m, d, wd: (days + 4).rem_euclid(7) }
}

fn floor_ms(sec: f64) -> i64 {
    (sec * 1000.0).floor() as i64
}

pub fn ymd(sec: f64) -> Ymd {
    civil_from_days(floor_ms(sec).div_euclid(DAY_MS))
}

pub fn utc_midnight(y: i64, m: i64, d: i64) -> i64 {
    days_from_civil(y, m, d) * 86_400
}

pub fn days_in_month(y: i64, m: i64) -> i64 {
    days_from_civil(y, m + 1, 1) - days_from_civil(y, m, 1)
}

pub fn date_str(sec: f64) -> Id {
    let t = ymd(sec);
    compact_str::format_compact!("{:04}-{:02}-{:02}", t.y, t.m, t.d)
}

pub fn iso_str(sec: f64) -> Id {
    let s = sec.floor() as i64;
    let t = civil_from_days(s.div_euclid(86_400));
    let r = s.rem_euclid(86_400);
    compact_str::format_compact!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.y, t.m, t.d, r / 3600, r % 3600 / 60, r % 60)
}

// ---------------------------------------------------------------------------
// JSON numbers: whole numbers carry no ".0", as in JavaScript
// ---------------------------------------------------------------------------

const MAX_SAFE: f64 = 9_007_199_254_740_992.0;

fn whole(f: f64) -> Option<i64> {
    (f.fract() == 0.0 && f.abs() <= MAX_SAFE).then_some(f as i64)
}

#[derive(Clone, Copy)]
pub struct Num(pub f64);

impl Serialize for Num {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match whole(self.0) {
            Some(i) => s.serialize_i64(i),
            None => s.serialize_f64(self.0),
        }
    }
}

pub fn num(f: f64) -> Value {
    match whole(f) {
        Some(i) => Value::from(i),
        None => Number::from_f64(f).map_or(Value::Null, Value::Number),
    }
}

/// Serializes a parsed JSON value with JavaScript number formatting.
pub struct Js<'a>(pub &'a Value);

impl Serialize for Js<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Number(n) if n.is_f64() => Num(n.as_f64().unwrap_or(0.0)).serialize(s),
            Value::Array(a) => {
                let mut q = s.serialize_seq(Some(a.len()))?;
                for v in a {
                    q.serialize_element(&Js(v))?;
                }
                q.end()
            }
            Value::Object(o) => {
                let mut m = s.serialize_map(Some(o.len()))?;
                for (k, v) in o {
                    m.serialize_entry(k, &Js(v))?;
                }
                m.end()
            }
            v => v.serialize(s),
        }
    }
}

/// An integer in JavaScript's sense: `5` and `5.0` both count.
pub fn as_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)),
        _ => None,
    }
}

/// The integer at `key`, or 0.
pub fn int_or_0(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(as_int).unwrap_or(0)
}

/// JavaScript's `String.prototype.trim`.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}

// ---------------------------------------------------------------------------
// OrderedMap
// ---------------------------------------------------------------------------

/// A map iterated in insertion order. Updating keeps an entry's place and
/// removing leaves the others in order, like a JavaScript `Map`. Tool results
/// and name lookups depend on that order.
#[derive(Clone)]
pub struct OrderedMap<T> {
    index: HashMap<Id, u32>,
    slots: Vec<Option<(Id, T)>>,
}

impl<T> Default for OrderedMap<T> {
    fn default() -> Self {
        Self { index: HashMap::new(), slots: Vec::new() }
    }
}

impl<T> OrderedMap<T> {
    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn contains(&self, k: &str) -> bool {
        self.index.contains_key(k)
    }

    pub fn get(&self, k: &str) -> Option<&T> {
        self.index.get(k).and_then(|&i| self.slots[i as usize].as_ref()).map(|(_, v)| v)
    }

    pub fn get_or_insert_with(&mut self, k: &str, f: impl FnOnce() -> T) -> &mut T {
        let i = match self.index.get(k) {
            Some(&i) => i as usize,
            None => {
                let i = self.slots.len();
                self.slots.push(Some((k.into(), f())));
                self.index.insert(k.into(), i as u32);
                i
            }
        };
        &mut self.slots[i].as_mut().expect("indexed slot is filled").1
    }

    pub fn remove(&mut self, k: &str) -> bool {
        let Some(i) = self.index.remove(k) else { return false };
        self.slots[i as usize] = None;
        if self.slots.len() > 64 && self.slots.len() > 2 * self.index.len() {
            self.slots.retain(Option::is_some);
            for (i, s) in self.slots.iter().enumerate() {
                if let Some((k, _)) = s {
                    self.index.insert(k.clone(), i as u32);
                }
            }
        }
        true
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().flatten().map(|(_, v)| v)
    }
}

impl<T: Serialize> Serialize for OrderedMap<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.slots.iter().flatten())
    }
}

impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for OrderedMap<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let rows = Vec::<(Id, T)>::deserialize(d)?;
        let mut m = Self { index: HashMap::with_capacity(rows.len()), slots: Vec::with_capacity(rows.len()) };
        for (k, v) in rows {
            m.index.insert(k.clone(), m.slots.len() as u32);
            m.slots.push(Some((k, v)));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar() {
        assert_eq!(utc_midnight(1970, 1, 1), 0);
        assert_eq!(utc_midnight(2024, 2, 29), 1_709_164_800);
        assert_eq!(utc_midnight(2023, 14, 30), utc_midnight(2024, 3, 1)); // 30 February carries over
        assert_eq!(utc_midnight(4001, 1, 1), 64_092_211_200);
        assert_eq!(ymd(64_092_211_200.0), Ymd { y: 4001, m: 1, d: 1, wd: 1 });
        assert_eq!(ymd(-0.5), Ymd { y: 1969, m: 12, d: 31, wd: 3 });
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(iso_str(1_709_164_799.9), "2024-02-28T23:59:59Z");
        for days in (-800_000..800_000).step_by(37) {
            let t = civil_from_days(days);
            assert_eq!(days_from_civil(t.y, t.m, t.d), days);
        }
    }

    #[test]
    fn javascript_numbers() {
        let v: Value = serde_json::from_str(r#"{"a":5.0,"b":[1.5,64092211200.0],"c":1e3,"d":"x"}"#).unwrap();
        assert_eq!(serde_json::to_string(&Js(&v)).unwrap(), r#"{"a":5,"b":[1.5,64092211200],"c":1000,"d":"x"}"#);
    }

    #[test]
    fn ordered_map_keeps_insertion_order_through_removals() {
        let mut m = OrderedMap::default();
        for i in 0..200 {
            *m.get_or_insert_with(&format!("k{i}"), || 0) = i;
        }
        for i in 0..150 {
            assert!(m.remove(&format!("k{i}")));
        }
        assert!(!m.remove("k0"));
        *m.get_or_insert_with("k160", || 0) = 1000; // an update keeps its place
        *m.get_or_insert_with("k0", || 0) = 0; // a re-insert goes last
        let v: Vec<i32> = m.values().copied().collect();
        assert_eq!((v.len(), m.len(), v[0], v[10], v[50]), (51, 51, 150, 1000, 0));
        let back: OrderedMap<i32> = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.values().copied().collect::<Vec<_>>(), v);
        assert_eq!(back.get("k199"), Some(&199));
    }
}
