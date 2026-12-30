// What SAM says of each setting so that a person can decide: a few words for beside
// its switch, and what a click on its name explains. A window shows them and has none
// of its own (apps::tell), and docs/permissions.md holds them word for word, which a
// test compares (set.toml, `explained`). So whoever changes one changes it there, too.

use crate::permissions::{ARGUMENTS, VARIABLE};
use serde_json::Value;

// The key of a setting, its few words, and three texts that say more than these: what
// the app can do with it, what is missing without it, and what is good to know. The
// few words of a folder are empty here, as they are its path (apps.rs). FOLDER stands
// for each folder that a person added, and ARGUMENTS for all start options.
type Words = (&'static str, &'static str, [&'static str; 3]);

// The areas of an app's page: the title of each; the keys of the settings that stand in
// another area, but by which an app also gets at what this one is about, so that nobody
// takes it for shut while one of them is on; and its own settings. Areas and settings
// have the order in which a page shows them, and a setting stands where the worst that
// it can do belongs. By X11 an app can use the windows of others. By the other three it
// may reach or start a program outside its sandbox (docs/security.md).
type Area = (&'static str, &'static [&'static str], &'static [Words]);
pub(crate) const AREAS: [Area; 4] = [
    (
        "Goes out",
        &["desktop.x11"],
        &[
            (
                "network.access",
                "The internet and your local network",
                [
                    "It uses the network as any program does: websites, the devices in your home \
                     network, such as a printer, and services that run on this computer.",
                    "The app has no network: websites, sign-ins and updates inside it do not \
                     work. With \"Desktop services\" or \"Media controls\" a narrow way out \
                     remains, for example a mail that it opens in your mail program.",
                    "SAM cannot limit it to single websites. Whatever the app can read in your \
                     folders, it can then also send away.",
                ],
            ),
            (
                "desktop.links_unasked",
                "Opens links in other programs by itself",
                [
                    "Links and files that the app opens start in other programs at once. By a \
                     link it can also send data out, even without \"Network access\".",
                    "Links still open, as long as \"Desktop services\" is on. Your desktop asks \
                     you first about files, about unusual links such as one that starts a game \
                     shop, and, where the app has no network, about every web link.",
                    "You can usually leave this off: a file may start as a program outside the \
                     sandbox. It does nothing without \"Desktop services\".",
                ],
            ),
            (
                "desktop.ssh_agent",
                "Uses your SSH keys, but cannot copy them",
                [
                    "It can log in to every computer that accepts your keys, also to this one \
                     where an SSH server runs here, and sign as you, for example in Git. Usually \
                     nothing asks you.",
                    "The app cannot use your keys, for Git or for logging in to servers.",
                    "Only for an app that you would trust with your servers, such as your code \
                     editor. It needs \"Network access\" too. What the app did meanwhile stays \
                     done after you switch this off.",
                ],
            ),
            (
                "desktop.show_in_folder",
                "Shows a saved file in your file manager",
                [
                    "A button such as \"Show in folder\" opens your file manager where the file \
                     lies.",
                    "Such a button usually does not work. The app still saves the file, and you \
                     look for it yourself.",
                    "Your file manager opens any address it is given. For an app without \
                     \"Network access\" this is a way out, so SAM then rates it higher.",
                ],
            ),
        ],
    ),
    (
        "Sees and hears you",
        &[],
        &[
            (
                "desktop.sound",
                "Plays sound and records your microphone",
                [
                    "It plays sound. At any time while it runs, it can also record your \
                     microphone and what other apps play, such as the voices in a call, and stop \
                     their sound.",
                    "The app is silent, and in a call nobody hears you.",
                    "SAM has one switch for all of it. It passes on sound and nothing else: no \
                     camera, and no other app's screen.",
                ],
            ),
            (
                "devices.camera",
                "Can film you while it runs",
                [
                    "It can film you at any time while it runs, also when you are not in a call. \
                     Do not count on being asked again.",
                    "The app finds no camera. A video call works without your picture.",
                    "Do not rely on the light beside the camera: with some cameras a program can \
                     switch it off. For a call, allow \"Sound & microphone\" too.",
                ],
            ),
            (
                "desktop.screen_sharing",
                "Your screen or a window, for video calls",
                [
                    "In a video call you can show your screen or one window. Your desktop asks \
                     which, but often remembers your answer, and then the app can record again \
                     without a question.",
                    "The app cannot share your screen. With \"X11 / XWayland\" it can still \
                     record the windows of other such apps.",
                    "Where your desktop offers to remember your answer, untick that, and it asks \
                     each time. Some desktops ask nothing at all. The app never controls your \
                     mouse or keyboard with this. It does nothing without \"Desktop services\".",
                ],
            ),
            (
                "desktop.x11",
                "Such apps can read each other's typing",
                [
                    "Apps that know only the older way can show their windows. But each of them \
                     can read what you type in the others, take pictures of their windows and \
                     control them.",
                    "An app that knows only X11 shows no window. An app that can use Wayland \
                     usually misses nothing, if your desktop offers that.",
                    "SAM proposes it only where the app or your desktop cannot use Wayland, as \
                     far as SAM can tell. While such an app runs, type no password in another \
                     X11 app.",
                ],
            ),
        ],
    ),
    (
        "Your files and passwords",
        &[
            "desktop.links_unasked",
            "desktop.ssh_agent",
            "desktop.x11",
            "files.all_of_usr",
        ],
        &[
            (
                "files.user_folders.documents",
                "",
                [
                    LEVELS,
                    UNSEEN,
                    "Letters, contracts and tax papers often lie here. You show the app less if \
                     you allow it a folder of its own, such as ~/Documents/Example.",
                ],
            ),
            (
                "files.user_folders.downloads",
                "",
                [
                    LEVELS,
                    UNSEEN,
                    "Browsers and chat apps save files here, for which they need Read & write. \
                     They then also see what other programs have saved here.",
                ],
            ),
            (
                "files.user_folders.pictures",
                "",
                [
                    LEVELS,
                    UNSEEN,
                    "Photos often hold the place and the time at which you took them. An app that \
                     only shows pictures needs no more than Read-only.",
                ],
            ),
            (
                "files.user_folders.music",
                "",
                [
                    LEVELS,
                    UNSEEN,
                    "A player needs no more than Read-only. Read & write is for apps that change \
                     or add songs.",
                ],
            ),
            (
                "files.user_folders.videos",
                "",
                [
                    LEVELS,
                    UNSEEN,
                    "A player needs no more than Read-only. A video editor needs Read & write to \
                     save its films here.",
                ],
            ),
            (
                "files.user_folders.desktop",
                "",
                [
                    LEVELS,
                    UNSEEN,
                    "It counts for all that lies on your desktop, also what you put there only \
                     for a moment.",
                ],
            ),
            (
                "files.opened_files",
                "Each file that you hand to it",
                [
                    "It gets each file that you hand to it with \"Open With\" in your file \
                     manager: this one file and nothing else of its folder. With Read & write it \
                     can also change the file.",
                    "The app does not start with a file that you hand to it, and SAM says why. \
                     Files in the folders that are on it can still open by itself.",
                    "A file that you pick inside the app, in its own \"Open…\" window, is \
                     something else: the app sees it only if you also allow the folder in which \
                     it lies.",
                ],
            ),
            (
                "desktop.saved_logins",
                "Can read and change every password",
                [
                    "It can read and change every login that your programs keep in your keyring \
                     or KWallet, not only its own.",
                    "The app cannot keep its login there. It may ask you to sign in again after \
                     each start.",
                    "It becomes Dangerous as soon as the app also has a way out: \"Network \
                     access\", \"Open links without asking\" or \"Open the file manager\". It \
                     could then send all your passwords away.",
                ],
            ),
            (
                FOLDER,
                "",
                [
                    LEVELS,
                    "The app does not see this folder, unless it lies in another one that is on. \
                     It stays in this list until you remove it.",
                    "Some folders SAM shows only for reading, even with Read & write: those from \
                     which other programs start or load something, and one that is also on as \
                     Read-only by another path. Its line then says why.",
                ],
            ),
            // The row that adds one.
            ("folder:", "", [""; 3]),
        ],
    ),
    (
        "Your computer",
        &[],
        &[
            (
                "desktop.wayland",
                "Shows its windows, apart from other apps",
                [
                    "It can show windows, and Wayland keeps apps apart: this one does not get \
                     what you type in other windows.",
                    "The app shows no window, unless \"X11 / XWayland\" is on.",
                    "Leave it on for every app that has a window.",
                ],
            ),
            (
                "desktop.gpu",
                "Fast graphics, which most apps need",
                [
                    "It draws with your graphics card, which films, games and web pages need to \
                     run smoothly. It can also compute with the card.",
                    "The app may be slow, and some games and editors may not start.",
                    "The card's driver is a large part of the system's core, so a fault in it is \
                     within the app's reach. The app can also read the serial number of your \
                     monitor.",
                ],
            ),
            (
                "devices.game_controllers",
                "Gamepads and joysticks",
                [
                    "It gets the buttons, sticks and triggers, also of a controller that you plug \
                     in while it runs. It could also fake their presses for other programs.",
                    "Games find no controller.",
                    "Some games find only a controller that is there when they start. If yours is \
                     missing, start the game again. Motion sensors, touchpad and lights do not \
                     work.",
                ],
            ),
            (
                "desktop.dbus",
                "File dialogs, printing, notifications",
                [
                    "It can open links, show file dialogs, print, send notifications and put its \
                     sign in the tray beside the clock.",
                    "Links, notifications and the tray do not work, and neither does \"Screen \
                     sharing\". Printing and your desktop's file dialogs are missing too, but \
                     some apps bring a file dialog of their own.",
                    "An app can send a notification under any name, also one that looks like \
                     SAM's. So a notification is no proof of who sent it.",
                ],
            ),
            (
                "desktop.media_keys",
                "Media keys, and keeps the screen on",
                [
                    "The keys for play and pause can control this app, and it can keep the screen \
                     on during a film. It can also lock the screen.",
                    "The keys usually do nothing in this app, and the screen may go dark during a \
                     film.",
                    "Useful for players and browsers. Some apps answer the keys only from their \
                     second start on, once SAM knows the name that they use.",
                ],
            ),
            (
                "desktop.input_method",
                "Typing in Chinese, Japanese and others",
                [
                    "You can type in this app with Fcitx or IBus, the programs for languages with \
                     many signs, such as Chinese and Japanese.",
                    "If you use one of the two, it may not work in this app. For everybody else \
                     nothing changes.",
                    "SAM proposes it for every app with a window. You can leave it on.",
                ],
            ),
            (
                "files.all_of_usr",
                "The programs in /usr, only for reading",
                [
                    "It can read all of /usr and use the programs there, above all compilers and \
                     what belongs to them. What it starts from there stays inside its sandbox.",
                    "The app still has the usual parts, such as /usr/bin. A code editor may lack \
                     what it needs to build programs.",
                    "It can change nothing there, but it learns which programs you have, and it \
                     can reach a program that waits for others in /usr. Most computers have none \
                     there. Keep no password in /usr, for example in a script in /usr/local/bin.",
                ],
            ),
            (
                "engine.nested_sandboxes",
                "Browsers usually need this to start",
                [
                    "It can build smaller sandboxes inside its own. Browsers do this to keep \
                     websites apart from each other.",
                    "Browsers, and the many chat apps and editors that are built on one, usually \
                     do not start.",
                    "More of the system's core is within the app's reach with it. So leave it as \
                     SAM proposed it, unless the app does not work.",
                ],
            ),
            (
                ARGUMENTS,
                "Options and variables for each start",
                [
                    "The app gets your text at each start. An option changes what it does, such \
                     as --disable-gpu. A variable is a small setting, such as \
                     QT_SCALE_FACTOR=1.5 for larger windows.",
                    "The app starts with its usual settings.",
                    "They do not open the sandbox, but they can weaken the app's own protection \
                     or send its data elsewhere. If a website tells you to set one, find out \
                     first what it does. Write no password in the options.",
                ],
            ),
        ],
    ),
];
const FOLDER: &str = "folder:PATH";
const LEVELS: &str = "Read-only: the app can open and copy every file in it, also in the folders \
                      inside. Read & write: it can also add, change, replace and delete files.";
const UNSEEN: &str = "The app does not see this folder, unless it lies in another one that is on. \
                      While \"Files you open with the app\" is on, you can still hand the app a \
                      single file from here, with \"Open With\" in your file manager.";

// Where the row with the key `key` stands among all, its area, and its words. None for
// what is no permission, such as HIDE and what the app may always do (apps.rs).
pub(crate) fn of(key: &Value) -> Option<(usize, &'static str, &'static Words)> {
    let key = match key.as_str()? {
        key if key.starts_with("folder:/") => FOLDER,
        key if key.starts_with(VARIABLE) => ARGUMENTS,
        key => key,
    };
    let all = AREAS.iter();
    let all = all.flat_map(|(area, _, all)| all.iter().map(move |words| (*area, words)));
    let mut all = all.enumerate();
    all.find_map(|(at, (area, words))| (words.0 == key).then_some((at, area, words)))
}
