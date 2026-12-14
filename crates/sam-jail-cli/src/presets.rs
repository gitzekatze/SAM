//! `sam-jail preset …`

use super::*;

pub(crate) fn preset_cmd(app: &Sam, out: &Out, cmd: PresetCmd) -> Result<()> {
    let store = PresetStore::new(&app.paths);
    match cmd {
        PresetCmd::List => {
            let all = sam_profile::all_presets(&app.paths)?;
            out.emit(&all, || {
                if all.is_empty() {
                    outln!("{}", sam_core::i18n::tr("You have no presets yet. Save an app's settings with `sam-jail preset save APP NAME`."));
                }
                let rw = risk_width();
                for p in &all {
                    outln!("{:<26} {} {}", p.name, risk_cell(p.risk, rw), p.description);
                }
            });
        }
        PresetCmd::Show { name } => {
            let p = sam_profile::find_preset(&app.paths, &name)?
                .with_context(|| format!("unknown preset '{name}'"))?;
            out.emit(&p, || out!("{}", preset_to_toml(&p).unwrap_or_default()));
        }
        PresetCmd::Apply {
            name,
            app: q,
            yes,
            expect,
        } => {
            let r = app.apply_preset(&q, &name, yes, expect.as_deref())?;
            if !r.applied {
                crate::exit_with(crate::EXIT_NOT_PASSED);
            }
            out.emit(&r, || {
                let c = &r.check;
                for s in &c.removes_needed {
                    outln!(
                        "  {} removes {s}, which the app likely needs",
                        paint("warning:", "33")
                    );
                }
                for s in &c.adds_dangerous {
                    outln!(
                        "  {} adds high-risk permission: {s}",
                        paint("warning:", "31")
                    );
                }
                // "Your files" turned on or raised: said as in every
                // question before it (owner decision D1 of 2026-12-03).
                if c.shows_places_outside_home {
                    outln!(
                        "  {} {}",
                        paint("warning:", "31"),
                        sam_core::permissions::your_files_outside_home_note()
                    );
                }
                if r.applied {
                    outln!(
                        "{}",
                        sam_core::i18n::trf(
                            "Applied “{preset}” (risk {before} → {after})",
                            &[
                                ("preset", &r.preset),
                                // The level's words, as `list` and
                                // `info` show them (owner decision 17
                                // of 2026-11-23).
                                ("before", &c.risk_before.words()),
                                ("after", &c.risk_after.words())
                            ]
                        )
                    );
                } else {
                    outln!(
                        "{}",
                        sam_core::i18n::tr("Not applied. Run again with --yes to confirm.")
                    );
                }
            });
        }
        PresetCmd::Template => {
            let p = sam_profile::preset_template();
            out.emit(&p, || out!("{}", preset_to_toml(&p).unwrap_or_default()));
        }
        PresetCmd::Save {
            app: q,
            name,
            description,
        } => {
            let p = app.save_preset_from_app(&q, &name, &description)?;
            out.emit(&p, || {
                outln!(
                    "{}",
                    sam_core::i18n::trf(
                        "Saved the preset “{name}” ({risk})",
                        // The level's words, not the internal name
                        // (owner decision 17 of 2026-11-23).
                        &[("name", &p.name), ("risk", &p.risk.words())]
                    )
                )
            });
        }
        PresetCmd::Delete { name } => {
            let ok = store.delete(&name)?;
            if !ok {
                bail!(
                    "{}",
                    sam_core::i18n::trf("no user preset named '{name}'", &[("name", &name)])
                );
            }
            out.emit(&json!({"deleted": name}), || {
                outln!(
                    "{}",
                    sam_core::i18n::trf("Deleted the preset “{name}”", &[("name", &name)])
                )
            });
        }
        PresetCmd::Duplicate { name, new_name } => {
            let mut p = sam_profile::find_preset(&app.paths, &name)?
                .with_context(|| format!("unknown preset '{name}'"))?;
            if sam_profile::find_preset(&app.paths, &new_name)?.is_some() {
                bail!(
                    "{}",
                    sam_core::i18n::trf(
                        "a preset named '{new_name}' already exists",
                        &[("new_name", &new_name)]
                    )
                );
            }
            p.name = new_name;
            p.created_at = 0;
            store.save(&mut p)?;
            out.emit(&p, || {
                outln!(
                    "{}",
                    sam_core::i18n::trf("Created the preset “{name}”", &[("name", &p.name)])
                )
            });
        }
        PresetCmd::Import { file } => {
            let mut p = read_preset_file(&file)?;
            let asked = p.name.clone();
            // Never over a preset of the same name (review F9).
            let path = store.import(&mut p)?;
            out.emit(&p, || {
                if p.name != asked {
                    outln!(
                        "{}",
                        sam_core::i18n::trf(
                            "A preset named “{asked}” already exists; the file was imported as “{name}”.",
                            &[("asked", &asked), ("name", &p.name)]
                        )
                    );
                }
                outln!(
                    "{}",
                    sam_core::i18n::trf(
                        "Imported “{name}” → {path}",
                        &[("name", &p.name), ("path", &tildify(&path))]
                    )
                )
            });
        }
        PresetCmd::Export { name, file } => {
            let p = sam_profile::find_preset(&app.paths, &name)?
                .with_context(|| format!("unknown preset '{name}'"))?;
            let text = preset_to_toml(&p)?;
            match &file {
                Some(f) => std::fs::write(f, &text)?,
                None if !out.json => out!("{text}"),
                None => {}
            }
            out.emit(&json!({"toml": text, "file": file}), || {
                if let Some(f) = &file {
                    outln!(
                        "{}",
                        sam_core::i18n::trf(
                            "Exported “{name}” → {path}",
                            &[("name", &p.name), ("path", &f.display())]
                        )
                    );
                }
            });
        }
        PresetCmd::Put => {
            let input = read_stdin()?;
            // Either format reads SAM 0.1.0's two names in the preset's
            // permissions by the same rule (`sam_core::names_of_sam_0_1_0`).
            let mut p: Preset = match sam_core::names_of_sam_0_1_0::from_json::<Preset>(
                &input,
                &["/permissions"],
            ) {
                Ok(p) => p,
                Err(_) => parse_preset_toml(&input).context(sam_core::i18n::tr(
                    "expected a preset as JSON or TOML on stdin",
                ))?,
            };
            if let Some(existing) = store.get(&p.name)? {
                p.created_at = existing.created_at;
            }
            store.save(&mut p)?;
            out.emit(&p, || {
                outln!(
                    "{}",
                    sam_core::i18n::trf("Saved the preset “{name}”", &[("name", &p.name)])
                )
            });
        }
    }
    Ok(())
}

/// The "undo" object of `group set`: for each app, the two permission sets
/// of a [`sam_runner::ops::PermissionChange`], each read with SAM 0.1.0's
/// two names as this SAM names them (`sam_core::names_of_sam_0_1_0`).
fn group_undo_from_json(
    text: &str,
) -> serde_json::Result<std::collections::BTreeMap<String, sam_runner::ops::PermissionChange>> {
    let mut value: Value = serde_json::from_str(text)?;
    if let Value::Object(apps) = &mut value {
        for change in apps.values_mut() {
            sam_core::names_of_sam_0_1_0::read_in_json(change, &["/from", "/to"]);
        }
    }
    serde_json::from_value(value)
}

/// `sam-jail group …`
pub(crate) fn group_cmd(app: &Sam, out: &Out, cmd: GroupCmd) -> Result<()> {
    match cmd {
        GroupCmd::List => {
            let apps = app.permission_overview()?;
            out.emit(&apps, || {
                for a in &apps {
                    let tags: Vec<&str> = a.tags.iter().map(|t| t.label.as_str()).collect();
                    outln!(
                        "{:<28} {}",
                        truncate(&a.summary.name, 28),
                        if tags.is_empty() {
                            "-".to_string()
                        } else {
                            tags.join(", ")
                        }
                    );
                }
            });
        }
        GroupCmd::Set {
            key,
            value,
            apps,
            dry_run,
            yes,
        } => {
            // What the change adds to any of the apps, asked before
            // anything is changed, about the very settings then saved: an
            // extra folder new to an app's list is cleaned once (decision
            // 7 of 2026-11-23).
            let r = app.group_change_asked(&key, &value, &apps, dry_run, |change| {
                gate::confirm(change, yes)
            })?;
            out.emit(&r, || {
                for a in &r.apps {
                    for s in &a.check.removes_needed {
                        outln!(
                            "  {} {} loses {s}, which it likely needs",
                            paint("warning:", "33"),
                            a.name
                        );
                    }
                }
                let n = r.apps.iter().filter(|a| a.changed).count();
                if dry_run {
                    outln!(
                        "{}",
                        sam_core::i18n::trn(
                            "Would change {key} to {value} for {n} app",
                            "Would change {key} to {value} for {n} apps",
                            n as u64,
                            // The value as stored, not as given.
                            &[("key", &key), ("value", &r.value)]
                        )
                    );
                } else {
                    outln!(
                        "{}",
                        sam_core::i18n::trn(
                            "Changed {key} to {value} for {n} app",
                            "Changed {key} to {value} for {n} apps",
                            n as u64,
                            &[("key", &key), ("value", &r.value)]
                        )
                    );
                    if r.apps.iter().any(|a| a.changed && a.running) {
                        outln!(
                            "{}",
                            sam_core::i18n::tr(
                                "Running apps use the new settings the next time they start."
                            )
                        );
                    }
                }
            });
        }
        GroupCmd::Restore { yes } => {
            let undo = group_undo_from_json(&read_stdin()?).context(sam_core::i18n::tr(
                "expected the \"undo\" object of `group set` as JSON on stdin",
            ))?;
            let n = app.group_restore(undo, |change| gate::confirm(change, yes))?;
            out.emit(&json!({"restored": n}), || {
                outln!(
                    "{}",
                    sam_core::i18n::trn(
                        "Restored the settings of {n} app.",
                        "Restored the settings of {n} apps.",
                        n as u64,
                        &[]
                    )
                )
            });
        }
    }
    Ok(())
}
