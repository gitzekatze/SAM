// The desktop's link portal, which opens a link or file of an app's outside
// its box and asks the person first where SAM says so (links.rs). It is a
// part of the program sam-jail alone, through GLib's D-Bus client, so that
// neither the library nor the helper in the box loads GLib.
//
// The portal answers a call at once, and a signal tells later what became of
// it, to the caller alone. A caller that leaves the bus misses that, and the
// portal closes the question it still shows. So SAM stays on the bus until
// the answer comes, ANSWER at most. The app goes on before that, so that none
// stands still behind a question: at once where SAM has the person asked, and
// after SOON where the portal asks by itself, as it does where no browser is
// the default.
//
// One question is open at a time. A new one ends the one before, as SAM
// leaves the bus, and is asked PAUSE after it closed, so that it never comes
// up under a click meant for the last; of several that wait for that, only
// the newest is asked. So a forgotten question keeps none of the app's later
// links closed, and an app cannot cover the screen with them.
//
// A web link's notification (links.rs) comes once it is the link's turn, right
// before its question, so a link that a newer one replaced sends none. SAM
// gives the notification service 5 s (notice.rs) and then asks all the same.
// Links that need no question do not wait. A link that is replaced meanwhile
// is not asked about, but the next one still comes PAUSE later, so that an app
// cannot cover the screen with notifications either.
//
// A question outlives the app that asked, as an installer hands over a file
// and ends: sam-jail waits for it (finish()) once all of the start is gone,
// the app's lock too, and says so, unless SAM is asked to close.

use gio::glib::variant::{Handle, ToVariant};
use gio::glib::{self, MainContext};
use gio::prelude::UnixFDListExtManual;
use gio::{Cancellable, DBusCallFlags, DBusConnection, DBusConnectionFlags as Flags};
use gio::{DBusSignalFlags, DBusSignalRef, UnixFDList};
use sam::{dbus, links::Wish, notice, run::ASKED};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

const NAME: &str = "org.freedesktop.portal.Desktop";
const PLACE: &str = "/org/freedesktop/portal/desktop";

const ANSWER: Duration = Duration::from_secs(300);
const SOON: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_secs(1);
// How often SAM looks whether something it waits for has come.
const LOOK: Duration = Duration::from_millis(50);

// The newest question, as long as it is open or waits for its turn.
static NEWEST: Mutex<Weak<()>> = Mutex::new(Weak::new());

fn newest() -> MutexGuard<'static, Weak<()>> {
    NEWEST.lock().unwrap_or_else(PoisonError::into_inner)
}

// Has the portal open `wish` (links::Portal).
pub fn open(wish: Wish, go_on: &mut dyn FnMut()) -> Result<(), &'static str> {
    let (mine, ask) = (Arc::new(()), wish.ask);
    let wanted = || !ask || newest().ptr_eq(&Arc::downgrade(&mine));
    if ask {
        let before = std::mem::replace(&mut *newest(), Arc::downgrade(&mine));
        while before.strong_count() > 0 {
            thread::sleep(LOOK);
        }
        if let (Some((title, text)), true) = (&wish.notice, wanted()) {
            notice::send(&wish.runtime, title, text);
            if !wanted() {
                thread::sleep(PAUSE);
            }
        }
        if !wanted() {
            return Err("the app asked for something else meanwhile");
        }
    }
    // The answer comes to this thread alone.
    let context = MainContext::new();
    let said = context.with_thread_default(|| asked(&context, wish, wanted, go_on));
    if ask {
        // The next question waits for `mine` to go.
        thread::sleep(PAUSE);
    }
    match said {
        Ok(Ok(Some(0))) => Ok(()),
        Ok(Ok(Some(1))) => Err("the desktop's question was closed"),
        Ok(Ok(Some(_))) => Err("the desktop's link portal did not open it"),
        _ => Err("the desktop's link portal did not answer"),
    }
}

// Calls the portal for `wish`, on a connection of its own to the session bus,
// and waits for the portal's answer while it is `wanted`: its code, or none
// where none came. Calls `go_on` once the app is to wait no longer.
fn asked(
    context: &MainContext,
    wish: Wish,
    wanted: impl Fn() -> bool,
    go_on: &mut dyn FnMut(),
) -> Result<Option<u32>, glib::Error> {
    let until = Instant::now() + ANSWER;
    let patience = if wish.ask { Duration::ZERO } else { SOON };
    let flags = Flags::AUTHENTICATION_CLIENT | Flags::MESSAGE_BUS_CONNECTION;
    // Not the network (clippy.toml): the bus is a socket in the runtime folder,
    // or where the person's own session says it is.
    #[expect(clippy::disallowed_methods)]
    let bus = DBusConnection::for_address_sync(
        &dbus::address(&wish.runtime).to_string_lossy(),
        flags,
        None,
        Cancellable::NONE,
    )?;
    let said = Rc::new(Cell::new(None));
    let heard = said.clone();
    // Before the call, so that no answer is missed. This connection makes one
    // call alone, so any answer is that call's.
    let _signal = bus.subscribe_to_signal(
        Some(NAME),
        Some("org.freedesktop.portal.Request"),
        Some("Response"),
        None,
        None,
        DBusSignalFlags::NONE,
        move |signal: DBusSignalRef| heard.set(signal.parameters.child_value(0).get()),
    );
    let options = HashMap::from([("ask", wish.ask.to_variant())]);
    let files = UnixFDList::new();
    let (function, body) = match wish.file {
        Some(file) => {
            let file = Handle(files.append(file)?);
            ("OpenFile", ("", file, options).to_variant())
        }
        None => ("OpenURI", ("", wish.link, options).to_variant()),
    };
    bus.call_with_unix_fd_list_sync(
        Some(NAME),
        PLACE,
        "org.freedesktop.portal.OpenURI",
        function,
        Some(&body),
        None,
        DBusCallFlags::NONE,
        -1,
        Some(&files),
        Cancellable::NONE,
    )?;
    let mut waits = Some((Instant::now() + patience, go_on));
    loop {
        if let Some((_, go_on)) = waits.take_if(|(end, _)| Instant::now() >= *end) {
            go_on();
        }
        if said.get().is_some() || !wanted() || bus.is_closed() || Instant::now() >= until {
            return Ok(said.get());
        }
        if !context.iteration(false) {
            thread::sleep(LOOK);
        }
    }
}

// Waits until no question is open, or SAM is asked to close, ANSWER at most,
// as a bus that stands still never lets go of one. An answered question goes
// after PAUSE, so SAM says that it waits only where it takes longer.
pub fn finish() {
    let begun = Instant::now();
    let mut told = false;
    while newest().strong_count() > 0 && !ASKED.load(SeqCst) && begun.elapsed() < ANSWER {
        if !told && begun.elapsed() > PAUSE * 2 {
            told = true;
            let _ = writeln!(
                io::stderr(),
                "sam-jail: the app has ended, and SAM waits for the answer to the desktop's \
                 question about what it opened; Ctrl-C closes the question"
            );
        }
        thread::sleep(LOOK);
    }
}
