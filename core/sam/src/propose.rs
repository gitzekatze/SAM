// The fewest permissions a new app needs, as far as SAM can tell. Without
// its rules yet it proposes none.

use crate::inspect::Seen;
use crate::intake::Asked;
use crate::places::Host;
use crate::Error;

// SAM's proposal for the new app of which the look saw `seen`, on `host`, in
// a session that offers Wayland or not (`wayland`), and what to tell the
// person beside it.
pub fn propose(host: &Host, _seen: &Seen, _wayland: bool) -> Result<(Asked, Vec<String>), Error> {
    Ok((Asked::of(host, "format = 1\n".into())?, Vec::new()))
}
