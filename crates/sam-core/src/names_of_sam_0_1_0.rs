//! The two names of SAM 0.1.0 that permission sets handed to SAM still
//! carry, read as this SAM names them before the permissions are read:
//! - raw Bubblewrap arguments, `[advanced] extra_backend_args`, read as
//!   `extra_bwrap_args`, which SAM no longer supports: read, they stop the
//!   start of an app that has them, and `set` refuses them. Ignored, they
//!   would be dropped without a word, and a dropped argument can drop a
//!   restriction the person counted on (`--unshare-net` kept an app off the
//!   network). Where both names hold a list, both lists stay, the old one
//!   first. A value that is no list stays as it is, so the input is
//!   refused as any value of the wrong kind is, never read without it;
//! - the network mode `filtered`, read as `none`, which is how SAM 0.1.0
//!   enforced it. Not read, it would refuse the whole input.
//!
//! One rule for every input that holds a permission set, whole or in
//! part: a preset file (TOML; presets have no format floor, unlike app
//! records, so a preset SAM 0.1.0 saved is still read with what it holds),
//! a permission set or preset handed in as JSON (`profile set`, `profile
//! change`, `add` and `preview` with `--permissions-stdin`, `evaluate`,
//! `verify --permissions-stdin`, `group restore`, `preset put`), as
//! scripts written for SAM 0.1.0 send it, and a value given to `set` or
//! `group set` (`PermissionSet::set_key`). SAM 0.1.0's key for the raw
//! arguments, `advanced.extra_backend_args`, is refused by `set`, `group
//! set` and `get` with the key's name now ([`key_named_now`]). App records
//! are not read this way: one of an older format is not read at all, and a
//! current one whose network says `filtered` is damaged.

use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;
use toml::Value as TomlValue;

/// The rule, once, for the value type of each format: `$Map` is a table
/// (an object), `$Value::$Table` its variant.
macro_rules! the_rule {
    ($name:ident, $Map:ty, $Value:ident, $Table:ident) => {
        fn $name(permissions: &mut $Map) {
            if let Some($Value::$Table(advanced)) = permissions.get_mut("advanced") {
                if let Some(old) = advanced.remove("extra_backend_args") {
                    let args = match (old, advanced.remove("extra_bwrap_args")) {
                        ($Value::Array(mut old), Some($Value::Array(new))) => {
                            old.extend(new);
                            $Value::Array(old)
                        }
                        // A value that is no list stays as it is, so the
                        // input is refused, as with any value of the wrong
                        // kind.
                        ($Value::Array(_), Some(new)) => new,
                        (old, _) => old,
                    };
                    advanced.insert("extra_bwrap_args".into(), args);
                }
            }
            if let Some($Value::$Table(network)) = permissions.get_mut("network") {
                if network.get("mode").and_then($Value::as_str) == Some("filtered") {
                    network.insert("mode".into(), $Value::String("none".into()));
                }
            }
        }
    };
}

the_rule!(rule_in_toml, toml::Table, TomlValue, Table);
the_rule!(
    rule_in_json,
    serde_json::Map<String, JsonValue>,
    JsonValue,
    Object
);

/// Reads the two names in a preset's `[permissions]` table.
pub fn read_in_toml(permissions: &mut toml::Table) {
    rule_in_toml(permissions);
}

/// Reads the two names in each permission set of `value` that `pointers`
/// name (JSON pointers: `""` is `value` itself, `"/permissions"` a preset's
/// set). A pointer that names nothing, or no object, is left alone.
pub fn read_in_json(value: &mut JsonValue, pointers: &[&str]) {
    for pointer in pointers {
        if let Some(JsonValue::Object(set)) = value.pointer_mut(pointer) {
            rule_in_json(set);
        }
    }
}

/// The key a setting has now, for a key SAM 0.1.0 gave it under another
/// name (`advanced.extra_backend_args`, the raw arguments), or None. `set`,
/// `group set` and `get` refuse such a key and name this one.
pub fn key_named_now(key: &str) -> Option<&'static str> {
    (key == "advanced.extra_backend_args").then_some("advanced.extra_bwrap_args")
}

/// Parses `text` as JSON and reads it as a `T` after the two names are read
/// in each permission set `pointers` names ([`read_in_json`]).
pub fn from_json<T: DeserializeOwned>(text: &str, pointers: &[&str]) -> serde_json::Result<T> {
    let mut value: JsonValue = serde_json::from_str(text)?;
    read_in_json(&mut value, pointers);
    serde_json::from_value(value)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test: a panic is a failed test
    use super::*;
    use crate::permissions::{NetworkMode, PermissionSet};

    /// The rule reads the same in both formats: a JSON set and the same set
    /// in TOML give the same permissions, for every shape of the two names.
    #[test]
    fn both_formats_read_the_names_of_sam_0_1_0_alike() {
        let cases = [
            serde_json::json!({"advanced": {"extra_backend_args": ["--unshare-net"]}}),
            serde_json::json!({"advanced": {"extra_backend_args": ["--a"], "extra_bwrap_args": ["--b"]}}),
            serde_json::json!({"advanced": {"extra_backend_args": []}}),
            serde_json::json!({"network": {"mode": "filtered"}}),
        ];
        let want = [
            (vec!["--unshare-net"], NetworkMode::None),
            (vec!["--a", "--b"], NetworkMode::None),
            (vec![], NetworkMode::None),
            (vec![], NetworkMode::None),
        ];
        for (case, (args, mode)) in cases.iter().zip(want) {
            let from_json: PermissionSet = from_json(&case.to_string(), &[""]).unwrap();
            let mut table: toml::Table = toml::Value::try_from(case).unwrap().try_into().unwrap();
            read_in_toml(&mut table);
            let from_toml: PermissionSet = toml::Value::Table(table).try_into().unwrap();
            assert_eq!(from_json, from_toml, "{case}");
            assert_eq!(from_json.advanced.removed_bwrap_args, args, "{case}");
            assert_eq!(from_json.network.mode, mode, "{case}");
        }
        // A value that is no list is refused, never dropped.
        let wrong = serde_json::json!({"advanced": {"extra_backend_args": "--unshare-net"}});
        assert!(from_json::<PermissionSet>(&wrong.to_string(), &[""]).is_err());
    }
}
