//! The notices that go with a release name every package in the program.

/// Packages that only a build or a test uses.
const NOT_IN_THE_PROGRAM: [&str; 7] = [
    "proc-macro2",
    "quote",
    "secret-filter-fake",
    "serde_derive",
    "syn",
    "toml_writer",
    "unicode-ident",
];
const OWN: [&str; 3] = ["agent-guard", "cmdfacts", "guard"];

#[test]
fn every_package_is_in_the_notices() {
    let lock = include_str!("../../../Cargo.lock");
    let notices = include_str!("../../../THIRD_PARTY_NOTICES.md");
    let said: Vec<&str> = notices
        .split(|c: char| !(c.is_alphanumeric() || "_-".contains(c)))
        .collect();
    let packages = lock.lines().filter_map(|line| line.strip_prefix("name = "));
    let missing: Vec<&str> = packages
        .map(|name| name.trim_matches('"'))
        .filter(|name| !NOT_IN_THE_PROGRAM.contains(name) && !OWN.contains(name))
        .filter(|name| !said.contains(name))
        .collect();
    assert_eq!(missing, [""; 0]);
}
