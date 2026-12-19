//! What a start's plan tells the person about the computer's files, for
//! the app page, `sam-jail info` and a terminal app's start line: one
//! answer, read from the plan ([`StartPlan`]), which the launch notes
//! take as well, never worked out a second time from the settings.

use std::path::PathBuf;

use sam_core::permissions::Access;
use sam_core::LaunchContext;

use crate::plan::{Grant, Origin, StartPlan, Why};
use crate::NotShown;

/// The extra read-only folders (`filesystem.custom_read`, as the person
/// wrote them) that the start of `plan` binds and then covers with the
/// empty folder in place of SAM's, because they lie in SAM's own folders
/// of this start, so the app sees nothing there. The app page names each
/// as not shown, and a terminal app's start line leaves each out
/// ([`crate::shown_extra_folders_of`]), from this one answer. A folder
/// inside one that SAM only keeps read-only, because hiding it would cover
/// too much, is not among them: it is shown read-only.
pub fn extra_reads_in_sams_folders_of(plan: &StartPlan) -> Vec<String> {
    plan.grants_from(Origin::ExtraRead)
        .filter(|g| g.why == Why::Granted && read_covered_as_sams(plan, g))
        .map(|g| g.written.clone())
        .collect()
}

/// Whether the start of `plan` covers the extra read-only folder `g` it
/// binds as lying in SAM's own folders.
pub(crate) fn read_covered_as_sams(plan: &StartPlan, g: &Grant) -> bool {
    sam_core::places::inside_sams_folders(&g.source, &plan.sams)
}

/// How the start of `plan` shows the whole home, if it shows it:
/// `Some(true)` read and write, `Some(false)` read-only, also where read
/// and write is granted and a protected place the start does not hide
/// really is the home, which the sandbox then locks read-only where the
/// app reaches it ([`sam_core::places::protected_place_at_home`]).
/// `None`: the app gets no whole home, only the home SAM keeps for it.
pub fn whole_home_of(ctx: &LaunchContext, plan: &StartPlan) -> Option<bool> {
    let fsp = &ctx.permissions.filesystem;
    fsp.home
        .then(|| fsp.home_access == Access::Rw && !home_locked_of(ctx, plan))
}

/// Where the start of `plan` shows the app's own home apart from the home,
/// writable, and where `HOME` leads: `/run/sam/home` with the whole home's
/// reading kind, the home shown read-only ([`crate::reading_kind`]).
/// `None` for every other start: without the whole home the own home is at
/// the home itself, and the whole home writable has none. The answer for
/// the texts that name this place beside the read-only home.
pub fn own_home_of(plan: &StartPlan) -> Option<PathBuf> {
    plan.own_home_at.clone()
}

/// Whether the start of `plan` locks a whole home granted read and write
/// read-only, because a protected place it does not hide really is the
/// home (`~/.config/sam` a link to it): the same answer the sandbox's lock
/// and its check take. The lock covers every place the start mounts inside
/// the home as well, so a user folder there set to read and write is
/// read-only too.
pub fn home_locked_of(ctx: &LaunchContext, plan: &StartPlan) -> bool {
    let fsp = &ctx.permissions.filesystem;
    fsp.home
        && fsp.home_access == Access::Rw
        && sam_core::places::protected_place_at_home(&ctx.host.home, &plan.sams).is_some()
}

/// With the whole home, the access at which the start of `plan` binds the
/// folders and files "your files" shows at the top of the home, where it
/// binds them at all: only where that access differs from the home's as
/// granted (read and write in a read-only home, read-only in a writable
/// one). `None`: "your files" binds no entry at the top at an access of
/// its own. The places outside the home that links at the top lead to
/// (`Origin::EntryTarget`) are not counted here.
pub fn your_files_access_of(plan: &StartPlan) -> Option<bool> {
    plan.grants_from(Origin::Entry)
        .find(|g| g.bound())
        .map(|g| g.writable)
}

/// Each granted user folder the start of `plan` does not show and names
/// in its launch note, by its key, with the note's words, in the order of
/// the keys: the app page takes this answer
/// ([`sam_core::warnings::PlanAnswers`]). A folder that is not there is
/// left out: whether it is there is the state of the computer at the
/// start, which the launch note names, not an answer to the settings.
pub fn user_folders_not_shown_of(ctx: &LaunchContext, plan: &StartPlan) -> Vec<(String, String)> {
    plan.user_folder_grants()
        .filter(|(_, g)| !matches!(g.why, Why::NotShown(NotShown::Missing)))
        .filter_map(|(key, g)| user_folder_told(ctx, key, g).map(|n| (key.to_string(), n)))
        .collect()
}

/// What the start says about the user folder `key` the plan decided as
/// `g`, if it does not show it and names it: never one only "your files"
/// shows that is not there or is set to the home itself
/// (`XDG_DESKTOP_DIR=$HOME`): it was not set, so that is no news.
pub(crate) fn user_folder_told(ctx: &LaunchContext, key: &str, g: &Grant) -> Option<String> {
    let Why::NotShown(why) = &g.why else {
        return None;
    };
    let unset = !ctx.permissions.filesystem.xdg_access(key).is_granted();
    if unset && matches!(why, NotShown::Missing | NotShown::Refused(_)) {
        return None;
    }
    Some(crate::user_folder_note(key, why, g.writable))
}

/// The user folders set to one place at different access that the start
/// of `plan` shows read-only there and names in its launch note, each
/// place with its keys ([`sam_core::places::user_folders_at_one_place`]):
/// never a place inside SAM's own folders, which the start does not show
/// at all.
pub fn user_folders_at_one_place_of(
    ctx: &LaunchContext,
    plan: &StartPlan,
) -> Vec<(PathBuf, Vec<&'static str>)> {
    sam_core::places::user_folders_at_one_place(&ctx.permissions, &ctx.host)
        .into_iter()
        .filter(|(place, _)| !sam_core::places::inside_sams_folders(place, &plan.sams))
        .collect()
}

/// What the start of `plan` tells the app page about the files it shows
/// ([`sam_core::warnings::PlanAnswers`]): the user folders it does not
/// show ([`user_folders_not_shown_of`]), those it shows read-only for
/// sharing one place ([`user_folders_at_one_place_of`]) and the extra
/// read-only folders it covers as SAM's
/// ([`extra_reads_in_sams_folders_of`]).
pub fn page_answers_of(ctx: &LaunchContext, plan: &StartPlan) -> sam_core::warnings::PlanAnswers {
    sam_core::warnings::PlanAnswers {
        user_folders_not_shown: user_folders_not_shown_of(ctx, plan),
        user_folders_at_one_place: user_folders_at_one_place_of(ctx, plan)
            .into_iter()
            .map(|(place, keys)| (place, keys.into_iter().map(str::to_string).collect()))
            .collect(),
        extra_reads_in_sams_folders: extra_reads_in_sams_folders_of(plan),
    }
}
