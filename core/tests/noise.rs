// The random pieces for terminal filters that the probe writes (--noise)
// and whose length the harness counts: the pieces that broke filters
// before (doubled escapes, escapes inside sequences, numbers that wrap at
// 16 or 32 bits, 8-bit controls raw and in UTF-8, string sequences and
// their ends) and random bytes, up to 40 a round, each round cut into
// pieces of random length, each piece for the output or the errors at
// random. From a fixed start (xorshift, as the terminal filter's fuzz test
// has it), so the same seed gives the same pieces.

const PIECES: &[&[u8]] = &[
    b"\x1b",
    b"\x1b\x1b",
    b"[",
    b"]",
    b"P",
    b"_",
    b"^",
    b"X",
    b"\\",
    b"\x07",
    b"\x18",
    b"\x1a",
    b"\x00",
    b"\x7f",
    b"52",
    b"5522",
    b"21",
    b"20",
    b"t",
    b";",
    b"0",
    b"1337",
    b"9",
    b":",
    b"?",
    b">",
    b"$",
    b"+q",
    b"tmux;",
    b"c;",
    b"eA==",
    "\u{9b}".as_bytes(),
    "\u{9d}".as_bytes(),
    "\u{9c}".as_bytes(),
    "\u{90}".as_bytes(),
    b"\x9b",
    b"\x9d",
    b"\x9c",
    b"\x90",
    b"\xc2",
    b"\xe2\x82",
    b"a",
    "é".as_bytes(),
    "€".as_bytes(),
    b"\r\n",
    b"m",
    b"q",
    b" ",
    b"%",
    b"G",
    b"n",
    b"6",
    b"999999999999",
    b"4294967317",
    b"65557",
    b"2;title",
    b"8;;http://x",
    b"u",
    b"h",
    b"l",
    b"?2004",
    b"1000",
    b"\x05",
    b"Z",
    b"4;1;?",
    b"11;?",
    b"|",
    b"G",
    b"f=100",
    b"\x1b]",
    b"\x1b[",
    b"\x1bP",
    b"\x1b\\",
];

// The random source, also of the harness's random AppImages.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

// Each piece of `rounds` rounds from `seed`, in order: whether it is for
// the errors, and its bytes.
pub fn each(seed: u64, rounds: u32, mut piece: impl FnMut(bool, &[u8])) {
    let mut rng = Rng(0x5a17_7e2d_1f00_d00d ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    for _ in 0..rounds {
        let mut round = Vec::new();
        for _ in 0..1 + rng.below(40) {
            if rng.below(10) == 0 {
                round.push(rng.next() as u8);
            } else {
                round.extend_from_slice(PIECES[rng.below(PIECES.len())]);
            }
        }
        let mut at = 0;
        while at < round.len() {
            let n = 1 + rng.below(round.len() - at);
            piece(rng.below(2) == 1, &round[at..at + n]);
            at += n;
        }
    }
}

// How many bytes `each` gives the output and the errors.
#[allow(dead_code)] // the harness counts the noise; the probe only writes it
pub fn counts(seed: u64, rounds: u32) -> (usize, usize) {
    let mut n = (0, 0);
    each(seed, rounds, |errors, p| {
        if errors {
            n.1 += p.len();
        } else {
            n.0 += p.len();
        }
    });
    n
}
