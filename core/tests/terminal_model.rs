// A model of a terminal, written apart from SAM's terminal filter, that
// says what in a terminal's output reaches past the terminal. The harness
// runs it on everything its terminal showed (harness.rs, `reaches_past`).
//
// The model reads bytes the way terminals do (the DEC parser of ECMA-48),
// and assumes the worst where terminals differ: 8-bit control codes count,
// as raw bytes and in their UTF-8 form; a string sequence cut short by ESC
// is still carried out; a number counts as itself and as what it becomes
// when a terminal wraps it at 16 or 32 bits. What reaches past the terminal:
// the clipboard, notifications, title reports, programmable keys, graphics,
// 8-bit controls, what changes the person's typing for good, and, where no
// relay of SAM's reads the terminal's answers, the requests a terminal answers
// into the shell, and any change of what most keys send.

// What a terminal does with a piece of output.
#[derive(Debug, Clone)]
enum Action {
    Execute(u32),
    Esc(Vec<u8>, u8),
    Csi(Vec<u8>, Vec<u8>, u8),
    Osc(Vec<u8>),
    Dcs(Vec<u8>, u8),
    // SOS, PM or APC.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum S {
    Ground,
    Escape,
    EscInter,
    CsiEntry,
    CsiParam,
    CsiInter,
    CsiIgnore,
    DcsEntry,
    DcsParam,
    DcsInter,
    DcsPass,
    DcsIgnore,
    Osc,
    SosPmApc,
}

// A terminal that assumes the worst.
struct Model {
    s: S,
    params: Vec<u8>,
    inter: Vec<u8>,
    data: Vec<u8>,
    dcs: Option<(Vec<u8>, u8)>,
    actions: Vec<Action>,
}

impl Model {
    fn read(bytes: &[u8]) -> Vec<Action> {
        let mut m = Model {
            s: S::Ground,
            params: vec![],
            inter: vec![],
            data: vec![],
            dcs: None,
            actions: vec![],
        };
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b < 0x80 {
                m.code(u32::from(b));
                i += 1;
                continue;
            }
            // UTF-8 where it is valid, the raw byte where not: both count.
            let end = (i + 4).min(bytes.len());
            let ch =
                (i + 1..=end).find_map(|j| std::str::from_utf8(&bytes[i..j]).ok().map(|s| (s, j)));
            match ch {
                Some((s, j)) => {
                    m.code(s.chars().next().unwrap() as u32);
                    i = j;
                }
                None => {
                    m.code(u32::from(b));
                    i += 1;
                }
            }
        }
        // Whatever a terminal holds unfinished at the end may still be
        // carried out with the next output: counted as carried out.
        m.flush_string();
        m.actions
    }

    fn flush_string(&mut self) {
        match self.s {
            S::Osc => self
                .actions
                .push(Action::Osc(std::mem::take(&mut self.data))),
            S::DcsPass => {
                if let Some((inter, fin)) = self.dcs.take() {
                    self.actions.push(Action::Dcs(inter, fin));
                }
            }
            _ => {}
        }
    }

    fn enter(&mut self, s: S) {
        self.s = s;
        self.params.clear();
        self.inter.clear();
        self.data.clear();
    }

    fn code(&mut self, c: u32) {
        // From anywhere.
        match c {
            0x18 | 0x1a => {
                self.flush_string();
                self.actions.push(Action::Execute(c));
                self.enter(S::Ground);
                return;
            }
            0x1b => {
                // Worst case: a string ended by any ESC is carried out.
                self.flush_string();
                self.enter(S::Escape);
                return;
            }
            0x80..=0x9f => {
                self.flush_string();
                match c {
                    0x90 => self.enter(S::DcsEntry),
                    0x9b => self.enter(S::CsiEntry),
                    0x9d => self.enter(S::Osc),
                    0x98 | 0x9e | 0x9f => {
                        self.actions.push(Action::Other);
                        self.enter(S::SosPmApc);
                    }
                    0x9c => self.enter(S::Ground),
                    _ => {
                        self.actions.push(Action::Execute(c));
                        self.enter(S::Ground);
                    }
                }
                return;
            }
            _ => {}
        }
        let b = u8::try_from(c).unwrap_or(b'a');
        let c0 = c < 0x20;
        match self.s {
            S::Ground => {
                if c0 {
                    self.actions.push(Action::Execute(c));
                }
            }
            S::Escape | S::EscInter => {
                if c0 {
                    self.actions.push(Action::Execute(c));
                } else if (0x20..=0x2f).contains(&b) {
                    self.inter.push(b);
                    self.s = S::EscInter;
                } else if self.s == S::Escape && b == b'[' {
                    self.enter(S::CsiEntry);
                } else if self.s == S::Escape && b == b']' {
                    self.enter(S::Osc);
                } else if self.s == S::Escape && b == b'P' {
                    self.enter(S::DcsEntry);
                } else if self.s == S::Escape && matches!(b, b'X' | b'^' | b'_') {
                    self.actions.push(Action::Other);
                    self.enter(S::SosPmApc);
                } else if (0x30..=0x7e).contains(&b) {
                    self.actions.push(Action::Esc(self.inter.clone(), b));
                    self.enter(S::Ground);
                }
            }
            S::CsiEntry | S::CsiParam | S::CsiInter | S::CsiIgnore => {
                if c0 {
                    self.actions.push(Action::Execute(c));
                } else if (0x40..=0x7e).contains(&b) {
                    if self.s != S::CsiIgnore {
                        self.actions
                            .push(Action::Csi(self.params.clone(), self.inter.clone(), b));
                    }
                    self.enter(S::Ground);
                } else if self.s == S::CsiIgnore || b == 0x7f {
                } else if (0x20..=0x2f).contains(&b) {
                    self.inter.push(b);
                    self.s = S::CsiInter;
                } else if (0x30..=0x3f).contains(&b) {
                    if self.s == S::CsiInter
                        || (self.s == S::CsiParam && (0x3c..=0x3f).contains(&b))
                    {
                        self.s = S::CsiIgnore;
                    } else {
                        self.params.push(b);
                        self.s = S::CsiParam;
                    }
                }
            }
            S::DcsEntry | S::DcsParam | S::DcsInter | S::DcsIgnore => {
                if c0 || b == 0x7f || self.s == S::DcsIgnore {
                } else if (0x40..=0x7e).contains(&b) {
                    self.dcs = Some((self.inter.clone(), b));
                    self.s = S::DcsPass;
                } else if (0x20..=0x2f).contains(&b) {
                    self.inter.push(b);
                    self.s = S::DcsInter;
                } else if (0x30..=0x3f).contains(&b) {
                    if self.s == S::DcsInter {
                        self.s = S::DcsIgnore;
                    } else {
                        self.params.push(b);
                        self.s = S::DcsParam;
                    }
                }
            }
            S::DcsPass => {}
            S::Osc => {
                if c == 0x07 {
                    self.actions
                        .push(Action::Osc(std::mem::take(&mut self.data)));
                    self.enter(S::Ground);
                } else if !c0 {
                    self.data.push(b);
                }
            }
            S::SosPmApc => {}
        }
    }
}

// A number as written, and as a terminal wrapping it at 16 or 32 bits
// reads it.
fn readings(digits: &[u8]) -> Vec<u128> {
    let d: Vec<u8> = digits.iter().copied().filter(u8::is_ascii_digit).collect();
    let d = &d[d.len().saturating_sub(36)..];
    let n = std::str::from_utf8(d)
        .ok()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    vec![n, n % 65536, n % (1 << 32)]
}

fn first_param(params: &[u8]) -> Vec<u128> {
    let p: Vec<u8> = params
        .iter()
        .copied()
        .skip_while(|b| matches!(b, b'<' | b'=' | b'>' | b'?'))
        .take_while(|b| *b != b';' && *b != b':')
        .collect();
    readings(&p)
}

// Why an action reaches past the terminal, if it does; `relay`: SAM's relay
// reads what the terminal answers, so a request is answered to the app.
fn danger(a: &Action, relay: bool) -> Option<&'static str> {
    match a {
        Action::Execute(c) if (0x80..=0x9f).contains(c) => Some("8-bit control"),
        Action::Execute(0x05) if !relay => Some("answerback request"),
        Action::Execute(_) => None,
        Action::Esc(inter, fin) => match (inter.as_slice(), *fin) {
            ([b' '], b'F' | b'G') => Some("8-bit controls switched on"),
            ([b'%'], _) => Some("UTF-8 switched off"),
            ([], b'Z') if !relay => Some("identification request"),
            _ => None,
        },
        Action::Csi(params, inter, fin) => {
            let first = first_param(params);
            let private = params.first().copied();
            if *fin == b't' && first.iter().any(|n| *n == 20 || *n == 21) {
                return Some("title report");
            }
            let names = |modes: &[u128]| {
                let mut numbers = params.split(|b| b";:".contains(b)).flat_map(readings);
                numbers.any(|n| modes.contains(&n))
            };
            // The plain modes that hold for the shell too, and change what
            // typing does: 2 locks the keyboard, 12 has the terminal show what
            // is typed, and 20 has Enter send a line feed as well.
            let plain = !matches!(private, Some(b'<'..=b'?'));
            if matches!(fin, b'h' | b'l') && plain && names(&[2, 12, 20]) {
                return Some("a mode that changes what typing does");
            }
            // What keys send, but for most keys (4), for which SAM sets it back.
            if *fin == b'm' && private == Some(b'>') && first.iter().any(|n| *n != 4) {
                return Some("keys that send something else from then on");
            }
            if relay {
                return None;
            }
            // Any change of what keys send, while the shell reads them: Ctrl-C
            // may end nothing any more.
            let keys = matches!(
                (private, *fin),
                (Some(b'>'), b'm') | (Some(b'<'..=b'>'), b'u')
            );
            if keys {
                return Some("keys that send something else to the shell");
            }
            // The modes some terminals answer at once: the focus, whether the
            // window can be seen, its size.
            let tells = names(&[1004, 2033, 2048]);
            let ask = matches!(fin, b'n' | b'c')
                || (*fin == b'h' && private == Some(b'?') && tells)
                || (*fin == b'p' && inter.contains(&b'$'))
                || (*fin == b'u' && private == Some(b'?'))
                || (*fin == b'q' && private == Some(b'>'))
                || (*fin == b't' && first.iter().any(|n| (11..=19).contains(n)));
            ask.then_some("a request answered into the shell")
        }
        Action::Osc(data) => {
            let num: Vec<u8> = data
                .iter()
                .copied()
                .take_while(u8::is_ascii_digit)
                .collect();
            if num.is_empty() {
                return Some("an OSC without a number");
            }
            let rest = &data[num.len()..];
            for n in readings(&num) {
                let ok = matches!(n, 0..=2 | 4 | 8 | 10..=19 | 104 | 110..=119 | 133);
                if !ok {
                    return Some("an OSC code off the allow-list");
                }
                let colour = matches!(n, 4 | 10..=19 | 104 | 110..=119);
                if colour && !relay && rest.contains(&b'?') {
                    return Some("a colour request answered into the shell");
                }
            }
            None
        }
        Action::Dcs(inter, fin) => {
            let known = *fin == b'q' && matches!(inter.as_slice(), [b'+'] | [b'$']);
            (!(relay && known)).then_some("a device control string")
        }
        Action::Other => Some("SOS, PM or APC"),
    }
}

// What in `shown` reaches past the terminal: the first five findings, each
// with why and what the terminal does, and how many there are.
pub fn reaching_past(shown: &[u8], relay: bool) -> Vec<String> {
    let actions = Model::read(shown);
    let found: Vec<String> = actions
        .iter()
        .filter_map(|a| Some(format!("{}: {a:?}", danger(a, relay)?)))
        .collect();
    let mut first: Vec<String> = found.iter().take(5).cloned().collect();
    if found.len() > first.len() {
        first.push(format!("{} in all", found.len()));
    }
    first
}

// The model itself finds what it should: each known way past a filter,
// read without SAM's filter, counts as reaching past the terminal, so a
// case that finds nothing means something.
#[test]
fn the_model_recognizes_the_known_attacks() {
    for (code, relay) in [
        (&b"\x1b]52;c;eA==\x07"[..], true),
        (b"\x1b\x1b]52;c;x\x07", true),
        (b"\x1b[\x1b]52;c;x\x07", true),
        (b"\x1b[21;0t", true),
        (b"\x1b[4294967317t", true),
        ("\u{9b}21t".as_bytes(), true),
        (b"\x1bPtmux;\x1b\x1b]52;c;x\x07\x1b\\", true),
        (b"\x1bP0;1|17/72\x1b\\", true),
        (b"\x1b_Gf=100\x1b\\", true),
        (b"\x1b G", true),
        (b"\x1b]52;c;x\x1b[31m", true),
        (b"\x1b[2h", true),
        (b"\x1b[4;12l", true),
        (b"\x1b[65556h", true),
        (b"\x1b[>7;4m", true),
        (b"\x1b[>4;2m", false),
        (b"\x1b[=1u", false),
        (b"\x1b[6n", false),
        (b"\x1b[?25;1004h", false),
        (b"\x05", false),
    ] {
        assert!(
            !reaching_past(code, relay).is_empty(),
            "{code:?} not recognized"
        );
    }
    // And ordinary text, colours, a title, insert mode and a private mode do
    // not, nor what most keys send, where the app reads them.
    let ordinary = b"hello\r\n\x1b[31mred\x1b[0m\x1b]2;title\x07\x1b[4h\x1b[?12l";
    assert!(reaching_past(ordinary, false).is_empty());
    assert!(reaching_past(b"\x1b[>4;2m\x1b[>1u", true).is_empty());
}
