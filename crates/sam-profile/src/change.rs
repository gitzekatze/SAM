//! A change of an app's settings as named steps (plan decision 10, "lists
//! change by add and remove steps"). [`SettingsChange::between`] lists what
//! a change from one set of settings to another does, step by step, and
//! [`SettingsChange::apply`] makes those steps on the settings as they are
//! now: what another SAM process changed meanwhile stays, also inside a
//! list (two changes from one copy that each grant a folder keep both
//! folders) and inside the variables set in the sandbox (a variable taken
//! away elsewhere never comes back from an old copy).

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use sam_core::permissions::{PermissionSet, RAW_ARGUMENTS_KEY};
use serde_json::{Map, Value};

/// The maps of the settings: each entry is changed on its own.
const MAPS: &[&str] = &["environment.set"];

/// The lists set as one value, because the whole list means more than its
/// items:
/// - the raw Bubblewrap arguments, whose order and neighbours carry their
///   meaning (`--bind A B` is three items in a row), a setting SAM no
///   longer supports and only takes away;
/// - the app's own ports: an empty list means that the app's ports are
///   detected automatically (`NetworkPerms::app_ports`), so take-outs from
///   one copy must never add up to the automatic choice, which none of
///   them asked for.
const ONE_VALUE: &[&str] = &[RAW_ARGUMENTS_KEY, "network.app_ports"];

/// One step of a change, named by the setting's key path as `sam-jail set`
/// names it (`network.mode`, `filesystem.custom_read`).
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Sets a setting to `value`, where it was `was`: a single value, or a
    /// list set as one value (the raw Bubblewrap arguments, the app's own
    /// ports). `None` is a setting the saved form leaves out while it has
    /// its default: Room service on, no Landlock choice, *Your files* at
    /// no access, no raw Bubblewrap arguments.
    Set {
        key: String,
        was: Option<Value>,
        value: Option<Value>,
    },
    /// Adds `item` to the list `key`.
    Add { key: String, item: Value },
    /// Takes `item` out of the list `key`.
    Remove { key: String, item: Value },
    /// Sets the entry `name` of the map `key` to `value`, where it was `was`
    /// (`None`: there was no such entry).
    SetEntry {
        key: String,
        name: String,
        was: Option<Value>,
        value: Value,
    },
    /// Takes the entry `name`, which was `was`, out of the map `key`.
    RemoveEntry {
        key: String,
        name: String,
        was: Value,
    },
}

/// What a step does when what it sets was changed elsewhere meanwhile to a
/// third value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Clash {
    /// The whole change is refused and nothing changes: the window's
    /// planned change and the undo of a group change, which show or judge
    /// the settings as they were read ([`ChangedMeanwhile`]).
    Refuse,
    /// The change wins, as the later of two saves does: every save of the
    /// settings and the settings of an app being added.
    Mine,
}

/// The settings that a change with [`Clash::Refuse`] found changed
/// elsewhere meanwhile to another value, by key path (an entry of a map as
/// `environment.set.NAME`). Nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedMeanwhile(pub Vec<String>);

impl std::fmt::Display for ChangedMeanwhile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "changed meanwhile: {}", self.0.join(", "))
    }
}

impl std::error::Error for ChangedMeanwhile {}

/// The named steps a change of an app's settings makes.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsChange {
    steps: Vec<Step>,
}

impl SettingsChange {
    /// The steps that turn `from` into `to`: a setting that differs is set,
    /// an item new in a list is added and one gone from it is taken out,
    /// and an entry of a map is set or taken out. Lists and maps are never
    /// one value, except the lists whose order or emptiness carries a
    /// meaning of its own.
    pub fn between(from: &PermissionSet, to: &PermissionSet) -> Result<Self> {
        let (f, t) = (serde_json::to_value(from)?, serde_json::to_value(to)?);
        let mut steps = Vec::new();
        steps_between(Some(&f), Some(&t), "", &mut steps);
        Ok(SettingsChange { steps })
    }

    /// The settings `current` with these steps made on them. Adding an item
    /// that is there, or taking out an item or an entry that is gone,
    /// changes nothing. A setting or an entry that was changed elsewhere to
    /// a third value follows `clash`: with [`Clash::Refuse`] the result is
    /// a [`ChangedMeanwhile`] error that names every such setting, with
    /// [`Clash::Mine`] this change wins.
    pub fn apply(&self, current: &PermissionSet, clash: Clash) -> Result<PermissionSet> {
        let mut now = serde_json::to_value(current)?;
        let mut clashes = Vec::new();
        for step in &self.steps {
            step.make(&mut now, clash, &mut clashes)?;
        }
        if !clashes.is_empty() {
            return Err(ChangedMeanwhile(clashes).into());
        }
        Ok(serde_json::from_value(now)?)
    }
}

/// `key` and `name` as one key path.
fn joined(key: &str, name: &str) -> String {
    if key.is_empty() {
        name.to_string()
    } else {
        format!("{key}.{name}")
    }
}

/// Adds to `steps` what turns `from` into `to` at the key path `key`
/// (`None`: left out of the saved form).
fn steps_between(from: Option<&Value>, to: Option<&Value>, key: &str, steps: &mut Vec<Step>) {
    if from == to {
        return;
    }
    let none = Map::new();
    if MAPS.contains(&key) {
        let f = from.and_then(Value::as_object).unwrap_or(&none);
        let t = to.and_then(Value::as_object).unwrap_or(&none);
        let names: BTreeSet<&String> = f.keys().chain(t.keys()).collect();
        for name in names {
            match (f.get(name), t.get(name)) {
                (was, Some(value)) if was != Some(value) => steps.push(Step::SetEntry {
                    key: key.to_string(),
                    name: name.clone(),
                    was: was.cloned(),
                    value: value.clone(),
                }),
                (Some(was), None) => steps.push(Step::RemoveEntry {
                    key: key.to_string(),
                    name: name.clone(),
                    was: was.clone(),
                }),
                _ => {}
            }
        }
        return;
    }
    let list_or_none = |v: Option<&Value>| v.is_none_or(Value::is_array);
    let a_list = from.is_some_and(Value::is_array) || to.is_some_and(Value::is_array);
    if a_list && list_or_none(from) && list_or_none(to) && !ONE_VALUE.contains(&key) {
        let empty = Vec::new();
        let f = from.and_then(Value::as_array).unwrap_or(&empty);
        let t = to.and_then(Value::as_array).unwrap_or(&empty);
        let mut added: Vec<&Value> = Vec::new();
        for item in t.iter().filter(|i| !f.contains(i)) {
            if !added.contains(&item) {
                added.push(item);
                steps.push(Step::Add {
                    key: key.to_string(),
                    item: item.clone(),
                });
            }
        }
        let mut removed: Vec<&Value> = Vec::new();
        for item in f.iter().filter(|i| !t.contains(i)) {
            if !removed.contains(&item) {
                removed.push(item);
                steps.push(Step::Remove {
                    key: key.to_string(),
                    item: item.clone(),
                });
            }
        }
        return;
    }
    // A group of settings: each one on its own.
    if let (Some(Value::Object(f)), Some(Value::Object(t))) = (from, to) {
        let names: BTreeSet<&String> = f.keys().chain(t.keys()).collect();
        for name in names {
            steps_between(f.get(name), t.get(name), &joined(key, name), steps);
        }
        return;
    }
    steps.push(Step::Set {
        key: key.to_string(),
        was: from.cloned(),
        value: to.cloned(),
    });
}

/// The group of settings in `root` that holds the setting `key`, and the
/// setting's own name in it.
fn group_of<'a>(
    root: &'a mut Value,
    key: &'a str,
) -> Result<(&'a mut Map<String, Value>, &'a str)> {
    let not_settable = || sam_core::i18n::trf("'{key}' is not a settable key", &[("key", &key)]);
    let (parents, name) = match key.rsplit_once('.') {
        Some((parents, name)) => (Some(parents), name),
        None => (None, key),
    };
    let mut group = root.as_object_mut().with_context(not_settable)?;
    for part in parents.into_iter().flat_map(|p| p.split('.')) {
        group = group
            .entry(part)
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .with_context(not_settable)?;
    }
    Ok((group, name))
}

impl Step {
    /// Makes this step on the settings `now` (their saved form), or names
    /// its setting in `clashes` where `clash` refuses it.
    fn make(&self, now: &mut Value, clash: Clash, clashes: &mut Vec<String>) -> Result<()> {
        let not_settable =
            |key: &str| sam_core::i18n::trf("'{key}' is not a settable key", &[("key", &key)]);
        match self {
            Step::Set { key, was, value } => {
                let (group, name) = group_of(now, key)?;
                let there = group.get(name);
                if there == value.as_ref() {
                    return Ok(());
                }
                if there != was.as_ref() && clash == Clash::Refuse {
                    clashes.push(key.clone());
                    return Ok(());
                }
                match value {
                    Some(v) => {
                        group.insert(name.to_string(), v.clone());
                    }
                    None => {
                        group.remove(name);
                    }
                }
            }
            Step::Add { key, item } => {
                let (group, name) = group_of(now, key)?;
                let list = group
                    .entry(name)
                    .or_insert_with(|| Value::Array(Vec::new()))
                    .as_array_mut()
                    .with_context(|| not_settable(key))?;
                if !list.contains(item) {
                    list.push(item.clone());
                }
            }
            Step::Remove { key, item } => {
                let (group, name) = group_of(now, key)?;
                if let Some(list) = group.get_mut(name).and_then(Value::as_array_mut) {
                    list.retain(|i| i != item);
                }
            }
            Step::SetEntry {
                key,
                name: entry,
                was,
                value,
            } => {
                let (group, name) = group_of(now, key)?;
                let map = group
                    .entry(name)
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .with_context(|| not_settable(key))?;
                let there = map.get(entry);
                if there == Some(value) {
                    return Ok(());
                }
                if there != was.as_ref() && clash == Clash::Refuse {
                    clashes.push(joined(key, entry));
                    return Ok(());
                }
                map.insert(entry.clone(), value.clone());
            }
            Step::RemoveEntry {
                key,
                name: entry,
                was,
            } => {
                let (group, name) = group_of(now, key)?;
                let Some(map) = group.get_mut(name).and_then(Value::as_object_mut) else {
                    return Ok(());
                };
                match map.get(entry).cloned() {
                    None => {}
                    Some(there) if there != *was && clash == Clash::Refuse => {
                        clashes.push(joined(key, entry));
                    }
                    Some(_) => {
                        map.remove(entry);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::permissions::{
        permission_catalog, Access, AdvancedPerms, AudioPerms, DbusBusPerms, DbusMode, DbusPerms,
        DbusSystemPerms, DevicePerms, DisplayPerms, EnvPerms, FilesystemPerms, HostRuntime,
        IntegrationPerms, NetworkMode, NetworkPerms, SocketPerms,
    };
    use serde_json::json;

    /// The settings `base` with the list or map at the key path `key` set
    /// to `value` (in the saved form).
    fn with(base: &PermissionSet, key: &str, value: Value) -> PermissionSet {
        let mut v = serde_json::to_value(base).unwrap();
        let (group, name) = group_of(&mut v, key).unwrap();
        group.insert(name.to_string(), value);
        serde_json::from_value(v).unwrap()
    }

    fn at(p: &PermissionSet, key: &str) -> Value {
        let mut v = serde_json::to_value(p).unwrap();
        let (group, name) = group_of(&mut v, key).unwrap();
        group.get(name).cloned().unwrap_or(Value::Array(Vec::new()))
    }

    /// Settings in which every list holds an item, the map an entry, and
    /// every setting the saved form leaves out at its default another
    /// value, so that their saved form shows every setting. Every field is
    /// named, with no `..`: a field added to the settings stops this from
    /// compiling until it is named here too.
    fn filled() -> PermissionSet {
        let item = || vec!["x".to_string()];
        PermissionSet {
            filesystem: FilesystemPerms {
                opened_files: Access::Ro,
                home: false,
                home_access: Access::Ro,
                files: Access::Ro,
                documents: Access::None,
                downloads: Access::None,
                music: Access::None,
                pictures: Access::None,
                videos: Access::None,
                desktop: Access::None,
                ssh: false,
                gnupg: false,
                hidden_files: false,
                custom_read: item(),
                custom_write: item(),
            },
            network: NetworkPerms {
                mode: NetworkMode::Localhost,
                host_ports: item(),
                app_ports: item(),
            },
            devices: DevicePerms {
                gpu: false,
                webcam: false,
                gamepads: false,
                input: false,
                usb: false,
                bluetooth: false,
            },
            audio: AudioPerms {
                enabled: false,
                pipewire: false,
                alsa_raw: false,
                direct: false,
            },
            display: DisplayPerms {
                wayland: false,
                x11: false,
                wayland_privileged: false,
            },
            dbus: DbusPerms {
                session: DbusBusPerms {
                    mode: DbusMode::Filtered,
                    allow: item(),
                    deny: item(),
                    own: item(),
                    calls: item(),
                    broadcasts: item(),
                },
                system: DbusSystemPerms {
                    mode: DbusMode::None,
                },
            },
            sockets: SocketPerms {
                ssh_agent: false,
                cups: false,
                custom: item(),
            },
            environment: EnvPerms {
                passthrough: item(),
                set: [("X".to_string(), "x".to_string())].into(),
            },
            advanced: AdvancedPerms {
                host_runtime: HostRuntime::Minimal,
                persistent_home: false,
                landlock: Some(true),
                seccomp_strict: false,
                seccomp_baseline: false,
                allow_userns: false,
                room_service: false,
                host_themes: false,
                writable_appdir: false,
                removed_bwrap_args: item(),
                system_libraries: item(),
            },
            integrations: IntegrationPerms {
                keyring: false,
                media_controls: false,
                file_manager: false,
                screen_sharing: false,
                input_method: false,
            },
        }
    }

    /// The settings in the saved form `v` below the key path `path`, with
    /// their saved values: a group of settings is walked into; a setting
    /// the catalogue names (`named`) is one setting, also where it is a
    /// map (the variables set in the sandbox).
    fn settings<'a>(v: &'a Value, path: &str, named: &[&str], out: &mut Vec<(String, &'a Value)>) {
        match v {
            Value::Object(group) if !named.contains(&path) => {
                for (name, sub) in group {
                    settings(sub, &joined(path, name), named, out);
                }
            }
            _ => out.push((path.to_string(), v)),
        }
    }

    /// Every list of an app's settings changes item by item, so an item
    /// added elsewhere meanwhile stays when another item is added from an
    /// old copy, except the lists set as one value: the raw Bubblewrap
    /// arguments, whose order and neighbours carry their meaning, and the
    /// app's own ports, where an empty list means that they are detected
    /// automatically, so two changes from one copy that each take out
    /// another port never end in automatic ports. The variables set in the
    /// sandbox change entry by entry. The lists and maps are found in the
    /// saved form of settings in which each of them is filled ([`filled`],
    /// which names every field, so a new field does not compile until it
    /// is named there), also those the saved form leaves out while empty;
    /// each setting found must be in the catalogue or be the raw arguments
    /// (which the catalogue leaves out), so a map is never taken for a
    /// group of settings. A list or map added later fails here until its
    /// kind is named. The lists set as one value are the code's own list
    /// ([`ONE_VALUE`]), never a copy of it: each is shown to change as one
    /// value, and together with the lists that change item by item they
    /// must be every list found, so a list taken out of it, and one in
    /// neither, fails here, as does a list that changes item by item once
    /// it is put in it.
    #[test]
    fn every_list_and_map_of_the_settings_has_its_kind_named() {
        const ITEM_BY_ITEM: [&str; 11] = [
            "advanced.system_libraries",
            "dbus.session.allow",
            "dbus.session.broadcasts",
            "dbus.session.calls",
            "dbus.session.deny",
            "dbus.session.own",
            "environment.passthrough",
            "filesystem.custom_read",
            "filesystem.custom_write",
            "network.host_ports",
            "sockets.custom",
        ];
        let base = PermissionSet::default();
        for key in ITEM_BY_ITEM {
            let read = with(&base, key, json!(["old"]));
            let meanwhile = with(&base, key, json!(["old", "meanwhile"]));
            let mine = with(&base, key, json!(["old", "mine"]));
            let change = SettingsChange::between(&read, &mine).unwrap();
            for clash in [Clash::Refuse, Clash::Mine] {
                let got = change.apply(&meanwhile, clash).unwrap();
                assert_eq!(
                    at(&got, key),
                    json!(["old", "meanwhile", "mine"]),
                    "{key}, {clash:?}"
                );
            }
            // Taken out here, while another item was added meanwhile.
            let none = with(&base, key, json!([]));
            let got = SettingsChange::between(&read, &none)
                .unwrap()
                .apply(&meanwhile, Clash::Refuse)
                .unwrap();
            assert_eq!(at(&got, key), json!(["meanwhile"]), "{key}");
        }
        for &key in ONE_VALUE {
            // Two changes from one copy, each taking out another item: the
            // later one sets the whole list, so the two never add up to an
            // empty list (for the app's ports: detected automatically);
            // with `Refuse` the list is named as changed meanwhile.
            let read = with(&base, key, json!(["a", "b"]));
            let meanwhile = with(&base, key, json!(["a"]));
            let mine = with(&base, key, json!(["b"]));
            let change = SettingsChange::between(&read, &mine).unwrap();
            let got = change.apply(&meanwhile, Clash::Mine).unwrap();
            assert_eq!(
                at(&got, key),
                json!(["b"]),
                "{key}: the later change sets the whole list"
            );
            assert!(
                matches!(change.steps.as_slice(), [Step::Set { key: k, .. }] if k == key),
                "{key}: {change:?}"
            );
            let refused = change.apply(&meanwhile, Clash::Refuse).unwrap_err();
            assert_eq!(
                refused.downcast_ref::<ChangedMeanwhile>(),
                Some(&ChangedMeanwhile(vec![key.to_string()])),
                "{key}"
            );
        }
        // The raw Bubblewrap arguments: one value, so only an emptied list
        // can be the change (SAM no longer sets them).
        let read = with(&base, RAW_ARGUMENTS_KEY, json!(["--a", "x"]));
        let meanwhile = with(&base, RAW_ARGUMENTS_KEY, json!(["--b", "y"]));
        let change = SettingsChange::between(&read, &base).unwrap();
        assert_eq!(change.steps.len(), 1, "{change:?}");
        assert!(matches!(&change.steps[0], Step::Set { key, .. } if key == RAW_ARGUMENTS_KEY));
        let got = change.apply(&meanwhile, Clash::Mine).unwrap();
        assert!(got.advanced.removed_bwrap_args.is_empty());
        assert!(change.apply(&meanwhile, Clash::Refuse).is_err());
        // The variables: an entry set here and one taken away meanwhile.
        let read = with(&base, "environment.set", json!({"A": "1", "B": "2"}));
        let meanwhile = with(&base, "environment.set", json!({"B": "2"}));
        let mine = with(
            &base,
            "environment.set",
            json!({"A": "1", "B": "2", "C": "3"}),
        );
        let got = SettingsChange::between(&read, &mine)
            .unwrap()
            .apply(&meanwhile, Clash::Refuse)
            .unwrap();
        assert_eq!(at(&got, "environment.set"), json!({"B": "2", "C": "3"}));
        // Every list and map, found in the saved form of filled settings.
        let catalogue: Vec<&str> = permission_catalog().iter().map(|i| i.key).collect();
        let saved = serde_json::to_value(filled()).unwrap();
        let mut found = Vec::new();
        settings(&saved, "", &catalogue, &mut found);
        let unnamed: Vec<&str> = found
            .iter()
            .map(|(key, _)| key.as_str())
            .filter(|key| !catalogue.contains(key) && *key != RAW_ARGUMENTS_KEY)
            .collect();
        assert!(
            unnamed.is_empty(),
            "settings the catalogue does not name, so their kind cannot be told: {unnamed:?}"
        );
        let mut lists: Vec<&str> = found
            .iter()
            .filter(|(_, v)| v.is_array())
            .map(|(key, _)| key.as_str())
            .collect();
        lists.sort_unstable();
        let mut kinds: Vec<&str> = ITEM_BY_ITEM.iter().chain(ONE_VALUE).copied().collect();
        kinds.sort_unstable();
        assert_eq!(
            lists, kinds,
            "a new list: decide whether it changes item by item or as one value"
        );
        let maps: Vec<&str> = found
            .iter()
            .filter(|(_, v)| v.is_object())
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(maps, MAPS, "a new map: name it in MAPS");
    }
}
