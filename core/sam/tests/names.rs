// The names an app asked for in vain, as SAM reads them from the D-Bus
// filter's record, which holds text of the app's: only a valid name the
// filter refused to give is one, and neither a flood nor a line without an
// end stops the reading. Which of them an app may own, the cases judge, on
// a real bus.

use std::io::Read;

fn line(name: &str) -> String {
    format!("Filtering message due to arg0 {name}, policy: 0 (required 3)\n")
}

#[test]
fn only_a_valid_name_the_filter_refused_is_read_from_its_record() {
    let good = ["org.example.App", "_a.b-2", "org.example.my_app"];
    let long = format!("org.{}", "x".repeat(252));
    let bad = [
        "",
        "org",
        "org.",
        ".org.example",
        "org..example",
        "org.example.*",
        "org.example.9",
        "org.-example",
        ":1.42",
        "org.example.\u{e9}",
        "org.example.a b",
        "org.example.\u{1b}[2J",
        &long,
    ];
    let mut record = bad.map(line).concat();
    // Another right refused, and the text inside another line.
    record += &line("org.example.Talk").replace("required 3", "required 2");
    record += &format!("C1: -> {}", line("org.example.Inside"));
    record += &good.map(line).concat().repeat(2);
    // A line the filter had no time to end.
    record += line("org.example.Cut").trim_end();
    let bytes = [b"\xff\xfe\n", record.as_bytes()].concat();
    assert_eq!(sam::names::asked(&bytes[..]), good.map(String::from).into());
    // An app writes a line of its own only by asking for a name with a line
    // end in it: SAM reads the name in it as if the app had asked for it.
    let forged = line(&format!("x\n{}y", line("org.example.Forged")));
    let asked = sam::names::asked(forged.as_bytes());
    assert_eq!(asked, ["org.example.Forged".into()].into());
}

#[test]
fn a_flood_is_read_to_its_end_and_gives_the_first_eight_names() {
    let endless = std::io::repeat(b'x').take(8 << 20);
    let names: Vec<String> = (0..50_000).map(|n| format!("org.example.N{n}")).collect();
    let many: String = names.iter().map(|n| line(n)).collect();
    let mut rest = std::io::Cursor::new(format!("\n{many}"));
    let asked = sam::names::asked(endless.chain(&mut rest));
    assert_eq!(asked, names[..8].iter().cloned().collect());
    // All of it, or the filter would wait for SAM.
    assert_eq!(rest.position(), rest.get_ref().len() as u64);
}
