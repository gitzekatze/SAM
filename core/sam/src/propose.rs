// The fewest permissions a new app needs, as far as SAM can tell: propose()
// writes them as a permissions text, which the person confirms or changes.
// It grants nothing by itself.
//
// It goes by two things (inspect.rs): the facts that the look at the app's
// files found, and the app's own desktop entry. Of the entry it takes the
// categories of the desktop standard, in one table (kind()), and whether the
// app is a terminal program; no word of its name or its comment, as an advert
// would grant by it, and no list of single apps. core/sam/tests/propose.toml
// holds what SAM proposes for 239 apps, and the most it may, but for one kind
// of editor that gets another folder (Kind::MediaEditor).
//
// Both may be a lie, as the AppImage's author writes them. A lie gets the app
// a larger proposal, never a grant: the network and X11 are rated "Think
// twice" (risk.rs), for which SAM asks. And whatever an app says, SAM
// proposes no folder but the user folders, not the saved logins, and nothing
// that is rated "Dangerous". The text holds no word of the app's: it is
// written from Permissions, which here holds only switches, levels and the
// names of the user folders, and read back as one handed in is (Asked::of).
//
// The one thing it takes from the computer, but for the user folders, is
// whether the session has X11 and no Wayland: there each app with a window
// gets X11, as it could show none otherwise. A session that names neither, as
// over SSH or in a script, does not say where the app will run, and counts as
// one with Wayland, which gets the app less.

use crate::inspect::{unquoted, Entry, Facts, Seen};
use crate::intake::Asked;
use crate::permissions::{Access, NetworkAccess, Permissions, UserFolder};
use crate::places::{self, Host};
use crate::risk::Risk;
use crate::Error;

// The first Electron that chooses Wayland by itself where the session has it,
// by the variable that display.rs sets.
const ELECTRON_ON_WAYLAND: (u32, u32) = (38, 2);

// What an app is, by its categories, as far as that decides a permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    // Browsers, chat, mail, downloads, and what says "Network" alone.
    Online,
    // It manages a computer from afar: the same without the downloads.
    Remote,
    Game,
    VideoEditor,
    // It edits audio or video and does not say which.
    MediaEditor,
    AudioEditor,
    Player,
    Pictures,
    // Offices, text editors, development tools and terminals.
    Documents,
    Music,
    Other,
}

// Whether one of the app's categories is one of `names`.
fn says(entry: &Entry, names: &str) -> bool {
    let named = |c: &String| names.split(' ').any(|n| c.eq_ignore_ascii_case(n));
    entry.categories.iter().any(named)
}

// The kind of the app: the first of these that fits.
fn kind(entry: &Entry) -> Kind {
    let says = |names| says(entry, names);
    let (edits, network) = (says("AudioVideoEditing"), says("Network"));
    let (audio, video) = (says("Audio"), says("Video"));
    let records = audio && says("Recorder Sequencer Midi");
    let talks = says("InstantMessaging Chat Email VideoConference Telephony");
    let pictures = says("Graphics 2DGraphics 3DGraphics RasterGraphics VectorGraphics Photography");
    let writes = says("Office WordProcessor Spreadsheet Presentation TextEditor Development IDE");
    let table = [
        (says("WebBrowser"), Kind::Online),
        (says("TerminalEmulator"), Kind::Documents),
        (says("Game"), Kind::Game),
        (talks, Kind::Online),
        (edits && video, Kind::VideoEditor),
        (edits && !audio, Kind::MediaEditor),
        (edits || records, Kind::AudioEditor),
        (says("Player TV"), Kind::Player),
        (says("AudioVideo") && !pictures, Kind::Player),
        (pictures, Kind::Pictures),
        (writes, Kind::Documents),
        (network && says("FileTransfer P2P"), Kind::Online),
        (says("Music"), Kind::Music),
        (network && says("RemoteAccess"), Kind::Remote),
        (network, Kind::Online),
    ];
    let first = table.into_iter().find(|row| row.0);
    first.map_or(Kind::Other, |row| row.1)
}

// What the rules give an app with the desktop entry `entry` and the facts
// `facts`, in a session that has X11 and no Wayland (`x11_only`) or any other.
fn fewest(entry: &Entry, facts: Option<&Facts>, x11_only: bool) -> Permissions {
    use Access::{ReadOnly, ReadWrite};
    use UserFolder::{Documents, Downloads, Music, Pictures, Videos};
    // Without facts the look failed, which leaves the entry empty too
    // (intake.rs, inspected()): SAM knows nothing of the app. It counts as
    // one without a program, for which no rule here gives anything that the
    // look did not see: it gets what every app with a window gets.
    let none = Facts::default();
    let facts = facts.unwrap_or(&none);
    let kind = kind(entry);
    // The folders by the kind; then the network, sound and the graphics cards.
    let folders: &[(UserFolder, Access)] = match kind {
        Kind::Online => &[(Downloads, ReadWrite)],
        Kind::VideoEditor => &[(Videos, ReadWrite), (Music, ReadOnly), (Pictures, ReadOnly)],
        Kind::MediaEditor => &[(Videos, ReadWrite), (Music, ReadOnly)],
        Kind::AudioEditor => &[(Music, ReadWrite), (Documents, ReadWrite)],
        Kind::Player => &[
            (Music, ReadWrite),
            (Videos, ReadWrite),
            (Pictures, ReadOnly),
        ],
        Kind::Pictures => &[(Pictures, ReadWrite), (Documents, ReadWrite)],
        Kind::Documents => &[(Documents, ReadWrite)],
        Kind::Remote | Kind::Game | Kind::Music | Kind::Other => &[],
    };
    let (network, sound, gpu) = match kind {
        Kind::Online | Kind::Remote => (true, true, true),
        // One that links network libraries is likely played with others.
        Kind::Game => (facts.network, true, true),
        Kind::VideoEditor | Kind::Player => (false, true, true),
        Kind::MediaEditor | Kind::AudioEditor => (false, true, false),
        Kind::Pictures => (false, false, true),
        Kind::Documents | Kind::Music | Kind::Other => (false, false, false),
    };
    // An Electron app needs X11 before the version that chooses Wayland, where
    // its version is unknown, and where the look saw no usable Wayland, as in
    // an app that sets itself to X11. Java draws through X11 alone, and of a
    // toolkit SAM does not know it cannot tell.
    let new = facts.electron_version >= Some(ELECTRON_ON_WAYLAND);
    let needs_x11 = match facts.electron {
        true => !(new && facts.wayland),
        false => facts.x11 && (!facts.wayland || facts.java || !facts.toolkit),
    };
    // Programs that link nothing to show a window load it, and the cards'
    // libraries with it, once they run.
    let loads = facts.programs > 0 && !facts.x11 && !facts.wayland && !facts.toolkit;
    let mut granted = Permissions {
        format: 1,
        ..Permissions::default()
    };
    granted.files.user_folders = folders.iter().copied().collect();
    // What only plays needs to change nothing it is handed.
    granted.files.opened_files = Some(match kind {
        Kind::Player | Kind::Music => ReadOnly,
        _ => ReadWrite,
    });
    if network {
        granted.network.access = NetworkAccess::Full;
    }
    granted.desktop.sound = sound || facts.sound;
    granted.engine.nested_sandboxes = facts.engine;
    // A terminal program shows no window and uses nothing of the desktop's.
    // That an app opens links without a question (links_unasked) SAM never
    // proposes: only the person can say so.
    if !entry.terminal {
        granted.desktop.wayland = true;
        // With X11 alone also one in which the look saw none: it may load that
        // once it runs, or get it with the system's own toolkit.
        granted.desktop.x11 = x11_only || needs_x11;
        granted.desktop.gpu = gpu || facts.gpu || loads;
        granted.desktop.dbus = true;
        granted.desktop.input_method = true;
        granted.desktop.media_keys = kind == Kind::Player;
        granted.devices.game_controllers = kind == Kind::Game;
    }
    granted
}

// SAM's proposal for the new app of which the look saw `seen`, on `host`, in
// a session that has X11 and no Wayland (`x11_only`) or any other, and what to
// tell the person beside it. SAM judges each user folder by itself, without the
// network, which would make every one "Think twice" and has a line of its own. One
// that is not there, that a place rule refuses, or that is rated "Think twice" or
// worse even so, as it leads into the system's own, is left out and named: no folder
// of SAM's own proposal fails the add it is for. An app that says it uses the network
// and does not get it hears so.
pub fn propose(host: &Host, seen: &Seen, x11_only: bool) -> Result<(Asked, Vec<String>), Error> {
    let entry = &seen.entry;
    let mut granted = fewest(entry, seen.facts.as_ref(), x11_only);
    let network = granted.network.access == NetworkAccess::Full;
    let mut tell = Vec::new();
    if !network && says(entry, "Network") {
        tell.push(format!(
            "The app, which calls itself \"{}\", says that it uses the network; SAM does not \
             propose it",
            unquoted(&entry.name)
        ));
    }
    let mut kept = granted.files.user_folders.clone();
    kept.retain(|folder, access| {
        let mut alone = Permissions::default();
        alone.files.user_folders.insert(*folder, *access);
        let why = match places::judge(host, &alone, &[]) {
            Err(Error::Refused { reason, .. }) => reason,
            Err(e) => e.to_string(),
            Ok(judged) if judged.shown[0].fd.is_none() => "it is not there".into(),
            Ok(judged) => {
                let (risk, words) = alone.grants(host.home(), &[], &judged.granted()).remove(0);
                if risk < Risk::ThinkTwice {
                    return true;
                }
                format!("with it the app could {words}")
            }
        };
        tell.push(format!(
            "SAM does not propose your {folder:?} folder: {why}"
        ));
        false
    });
    // The file manager shows what is in a granted folder. It also opens any
    // address it is handed, so an app without the network does not get it.
    granted.desktop.show_in_folder = network && granted.desktop.dbus && !kept.is_empty();
    granted.files.user_folders = kept;
    let text = toml::to_string(&granted).map_err(crate::apps::failed)?;
    Ok((Asked::of(host, text)?, tell))
}
