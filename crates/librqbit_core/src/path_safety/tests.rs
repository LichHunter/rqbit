use std::path::{Path, PathBuf};

use super::*;

const WINDOWS: bool = true;
const UNIX: bool = false;

#[test]
fn structural_problems_are_refused_on_both_platforms() {
    for windows in [UNIX, WINDOWS] {
        assert_eq!(component_problem("", windows), Some(PathProblem::Empty));
        assert_eq!(
            component_problem(".", windows),
            Some(PathProblem::CurrentDir)
        );
        assert_eq!(
            component_problem("..", windows),
            Some(PathProblem::ParentDir)
        );
        for name in [
            "a/b",
            "/",
            "/etc",
            "a/",
            "\\",
            "a\\b",
            "\\\\?\\C:\\x",
            "C:\\x",
        ] {
            assert_eq!(
                component_problem(name, windows),
                Some(PathProblem::Separator),
                "{name:?} windows={windows}"
            );
        }
        for name in ["\0", "a\0b", "a\0"] {
            assert_eq!(
                component_problem(name, windows),
                Some(PathProblem::Nul),
                "{name:?} windows={windows}"
            );
        }
        assert!(PathProblem::Nul.is_structural());
    }
    for problem in [
        PathProblem::DrivePrefix,
        PathProblem::ForbiddenChar,
        PathProblem::ReservedDeviceName,
        PathProblem::TrailingDotOrSpace,
    ] {
        assert!(!problem.is_structural(), "{problem:?}");
    }
}

#[test]
fn names_that_are_fine_on_linux_stay_valid_there() {
    for name in [
        "a:b",
        "C:",
        "C:foo",
        "name:stream",
        "CON",
        "con.txt",
        "nul",
        "COM1",
        "lpt9.log",
        "a.",
        "a ",
        "a b",
        " a",
        "...",
        "<a>",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
        "tab\there",
        "bell\x07",
        "\u{7f}",
        "...and so on",
        ".hidden",
        "...x",
        "x...",
        "\u{ff1a}",
        "caf\u{e9}",
        "\u{1f600}",
        "CONIN$",
        "a\u{feff}b",
    ] {
        assert_eq!(component_problem(name, UNIX), None, "{name:?}");
        assert_eq!(portable_component(name, UNIX), name, "{name:?}");
        assert!(
            matches!(portable_component(name, UNIX), Cow::Borrowed(_)),
            "{name:?} is not copied"
        );
    }
}

#[test]
fn every_windows_case_is_found() {
    let cases: &[(&str, PathProblem)] = &[
        // Drive prefixes. `push("C:")` and `push("C:\\x")` replace the whole path on Windows.
        ("C:", PathProblem::DrivePrefix),
        ("c:", PathProblem::DrivePrefix),
        ("Z:", PathProblem::DrivePrefix),
        ("C:foo", PathProblem::DrivePrefix),
        ("C:foo.txt", PathProblem::DrivePrefix),
        // `?` and a UNC or verbatim prefix need separators, which are structural, and the
        // question mark, which is not allowed.
        ("?", PathProblem::ForbiddenChar),
        // Alternate data streams.
        ("name:stream", PathProblem::ForbiddenChar),
        ("name:stream:$DATA", PathProblem::ForbiddenChar),
        ("a:", PathProblem::DrivePrefix),
        (":a", PathProblem::ForbiddenChar),
        ("1:a", PathProblem::ForbiddenChar),
        // The other forbidden characters.
        ("a<b", PathProblem::ForbiddenChar),
        ("a>b", PathProblem::ForbiddenChar),
        ("a\"b", PathProblem::ForbiddenChar),
        ("a|b", PathProblem::ForbiddenChar),
        ("a?b", PathProblem::ForbiddenChar),
        ("a*b", PathProblem::ForbiddenChar),
        ("a\x01b", PathProblem::ForbiddenChar),
        ("a\tb", PathProblem::ForbiddenChar),
        ("a\nb", PathProblem::ForbiddenChar),
        ("a\x1fb", PathProblem::ForbiddenChar),
        // Reserved device names, in any case and with any extension.
        ("CON", PathProblem::ReservedDeviceName),
        ("con", PathProblem::ReservedDeviceName),
        ("Con", PathProblem::ReservedDeviceName),
        ("PRN", PathProblem::ReservedDeviceName),
        ("AUX", PathProblem::ReservedDeviceName),
        ("NUL", PathProblem::ReservedDeviceName),
        ("nul", PathProblem::ReservedDeviceName),
        ("COM0", PathProblem::ReservedDeviceName),
        ("COM1", PathProblem::ReservedDeviceName),
        ("com5", PathProblem::ReservedDeviceName),
        ("COM9", PathProblem::ReservedDeviceName),
        ("LPT0", PathProblem::ReservedDeviceName),
        ("LPT1", PathProblem::ReservedDeviceName),
        ("lpt9", PathProblem::ReservedDeviceName),
        ("COM\u{b9}", PathProblem::ReservedDeviceName),
        ("COM\u{b2}", PathProblem::ReservedDeviceName),
        ("LPT\u{b3}", PathProblem::ReservedDeviceName),
        ("CONIN$", PathProblem::ReservedDeviceName),
        ("conout$", PathProblem::ReservedDeviceName),
        ("CON.txt", PathProblem::ReservedDeviceName),
        ("con.tar.gz", PathProblem::ReservedDeviceName),
        ("NUL.", PathProblem::ReservedDeviceName),
        ("aux.c", PathProblem::ReservedDeviceName),
        ("COM1.txt", PathProblem::ReservedDeviceName),
        ("LPT3.x.y", PathProblem::ReservedDeviceName),
        ("CON .txt", PathProblem::ReservedDeviceName),
        ("CON  ", PathProblem::ReservedDeviceName),
        ("CON.", PathProblem::ReservedDeviceName),
        // Trailing dots and spaces.
        ("a.", PathProblem::TrailingDotOrSpace),
        ("a ", PathProblem::TrailingDotOrSpace),
        ("a. .", PathProblem::TrailingDotOrSpace),
        ("...", PathProblem::TrailingDotOrSpace),
        ("file.txt.", PathProblem::TrailingDotOrSpace),
        (" ", PathProblem::TrailingDotOrSpace),
    ];
    for (name, problem) in cases {
        assert_eq!(component_problem(name, WINDOWS), Some(*problem), "{name:?}");
    }
}

#[test]
fn names_that_are_fine_on_windows() {
    for name in [
        "a",
        "a b",
        " a",
        "a.b",
        ".hidden",
        "a-b_c",
        "caf\u{e9}",
        "\u{ff1a}",
        "\u{1f600}",
        // Not the device names: only a name that is exactly the device up to a dot.
        "CONSOLE",
        "CON1",
        "COM",
        "COM10",
        "COM1a",
        "LPT",
        "LPT10",
        "NULL",
        "AUXILIARY",
        "PRN2",
        "xCON",
        "a.CON",
        "_CON",
        "COM\u{2074}",
        "CONIN",
        "CONIN$x",
        "\u{7f}",
    ] {
        assert_eq!(component_problem(name, WINDOWS), None, "{name:?}");
        assert!(
            matches!(portable_component(name, WINDOWS), Cow::Borrowed(_)),
            "{name:?} is not copied"
        );
    }
}

#[test]
fn windows_names_are_rewritten_to_good_ones() {
    let cases: &[(&str, &str)] = &[
        ("C:", "C_"),
        ("C:foo", "C_foo"),
        ("name:stream", "name_stream"),
        ("a<b>c", "a_b_c"),
        ("a\"b|c?d*e", "a_b_c_d_e"),
        ("a\x01b\tc", "a_b_c"),
        ("CON", "_CON"),
        ("con.txt", "_con.txt"),
        ("Aux.tar.gz", "_Aux.tar.gz"),
        ("COM1", "_COM1"),
        ("LPT\u{b9}.x", "_LPT\u{b9}.x"),
        ("CONIN$", "_CONIN$"),
        // The trailing dot or space is rewritten first, and `CON_` is no device.
        ("CON ", "CON_"),
        ("CON.", "CON_"),
        ("NUL. .", "NUL___"),
        ("CON .txt", "_CON .txt"),
        ("a.", "a_"),
        ("a ", "a_"),
        ("a. .", "a___"),
        ("...", "___"),
        (" ", "_"),
        ("file.txt.", "file.txt_"),
        // The device name is looked for after the characters are replaced: `CON:x` is no
        // device (and `CON_x` is a plain name).
        ("CON:x", "CON_x"),
    ];
    for (name, expected) in cases {
        let got = portable_component(name, WINDOWS);
        assert_eq!(got, *expected, "{name:?}");
        assert_eq!(
            component_problem(&got, WINDOWS),
            None,
            "{name:?} -> {got:?}"
        );
    }
}

#[test]
fn structural_problems_are_not_rewritten() {
    for name in ["", ".", "..", "a/b", "a\\b", "a\0b", "\0"] {
        assert_eq!(portable_component(name, WINDOWS), name, "{name:?}");
        assert_eq!(portable_component(name, UNIX), name, "{name:?}");
    }
}

/// Every string over a few tricky pieces, up to four of them.
fn every_name() -> Vec<String> {
    let pieces = [
        "", "a", "C", ":", ".", " ", "CON", "com", "1", "\u{b9}", "$", "\x01", "?", "/", "\\",
        "\0", "LPT", "x",
    ];
    let mut names = vec![String::new()];
    let mut layer = vec![String::new()];
    for _ in 0..4 {
        let mut next = Vec::new();
        for base in &layer {
            for piece in pieces {
                next.push(format!("{base}{piece}"));
            }
        }
        names.extend(next.iter().cloned());
        layer = next;
    }
    names.sort();
    names.dedup();
    return names;
}

#[test]
fn rewriting_always_gives_a_good_name_and_is_stable() {
    let names = every_name();
    assert!(names.len() > 20_000, "{}", names.len());
    for name in &names {
        // On Linux nothing is rewritten.
        assert_eq!(portable_component(name, UNIX), *name);
        // Windows: unless the name is refused outright, the result is good.
        let rewritten = portable_component(name, WINDOWS);
        match component_problem(name, WINDOWS) {
            Some(p) if p.is_structural() => {
                assert_eq!(rewritten, *name, "{name:?}");
            }
            _ => {
                assert_eq!(
                    component_problem(&rewritten, WINDOWS),
                    None,
                    "{name:?} -> {rewritten:?}"
                );
                // Stable: a name that is good stays as it is.
                assert_eq!(
                    portable_component(&rewritten, WINDOWS),
                    rewritten,
                    "{name:?}"
                );
                // At most the `_` of a device name is added.
                assert!(
                    rewritten.chars().count() <= name.chars().count() + 1,
                    "{name:?} -> {rewritten:?}"
                );
                // A name that was good is untouched.
                if component_problem(name, WINDOWS).is_none() {
                    assert_eq!(rewritten, *name);
                }
            }
        }
        // The platform rules never accept what the structural ones refuse.
        if component_problem(name, UNIX).is_some() {
            assert!(component_problem(name, WINDOWS).is_some(), "{name:?}");
        }
    }
}

#[test]
fn every_ascii_character_is_classified() {
    for code in 0u32..0x80 {
        let c = char::from_u32(code).unwrap();
        // Two letters first, so that a `:` is not read as a drive prefix.
        let name = format!("ab{c}b");
        let on_windows = component_problem(&name, WINDOWS);
        let on_unix = component_problem(&name, UNIX);
        match c {
            '/' | '\\' => {
                assert_eq!(on_unix, Some(PathProblem::Separator), "{code:#x}");
                assert_eq!(on_windows, Some(PathProblem::Separator), "{code:#x}");
            }
            '\0' => {
                assert_eq!(on_unix, Some(PathProblem::Nul), "{code:#x}");
                assert_eq!(on_windows, Some(PathProblem::Nul), "{code:#x}");
            }
            '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\x01'..='\x1f' => {
                assert_eq!(on_unix, None, "{code:#x}");
                assert_eq!(on_windows, Some(PathProblem::ForbiddenChar), "{code:#x}");
            }
            _ => {
                assert_eq!(on_unix, None, "{code:#x}");
                assert_eq!(on_windows, None, "{code:#x}");
            }
        }
    }
}

#[test]
fn names_that_differ_in_case_are_one_name_on_windows() {
    assert_eq!(name_key("Readme.TXT", WINDOWS), "readme.txt");
    assert_eq!(name_key("Readme.TXT", UNIX), "Readme.TXT");
    assert_eq!(name_key("a", WINDOWS), name_key("A", WINDOWS));
    assert_ne!(name_key("a", UNIX), name_key("A", UNIX));
}

fn relative(path: &str, windows: bool) -> Result<(), PathEscape> {
    return check_relative_path(Path::new(path), windows);
}

fn component_error(index: usize, component: &str, problem: PathProblem) -> PathEscape {
    return PathEscape::Component {
        index,
        component: component.to_owned(),
        problem,
    };
}

#[test]
fn relative_paths_on_linux() {
    for ok in [
        "a",
        "a/b",
        "a/b/c.txt",
        // `:` and Windows-only names are legitimate there.
        "a:b",
        "C:foo",
        "d/CON",
        "d/con.txt/x",
        "a./b ",
        ".pad/12",
        ".hidden/.also",
    ] {
        assert_eq!(relative(ok, UNIX), Ok(()), "{ok:?}");
    }
    assert_eq!(relative("", UNIX), Err(PathEscape::Empty));
    assert_eq!(relative("/", UNIX), Err(PathEscape::Absolute));
    assert_eq!(relative("/etc/passwd", UNIX), Err(PathEscape::Absolute));
    assert_eq!(
        relative("a//b", UNIX),
        Err(component_error(1, "", PathProblem::Empty))
    );
    assert_eq!(
        relative("a/", UNIX),
        Err(component_error(1, "", PathProblem::Empty))
    );
    assert_eq!(
        relative("../a", UNIX),
        Err(component_error(0, "..", PathProblem::ParentDir))
    );
    assert_eq!(
        relative("a/../b", UNIX),
        Err(component_error(1, "..", PathProblem::ParentDir))
    );
    assert_eq!(
        relative("a/..", UNIX),
        Err(component_error(1, "..", PathProblem::ParentDir))
    );
    assert_eq!(
        relative("./a", UNIX),
        Err(component_error(0, ".", PathProblem::CurrentDir))
    );
    assert_eq!(
        relative("a/./b", UNIX),
        Err(component_error(1, ".", PathProblem::CurrentDir))
    );
    // A backslash is not a separator in a Linux path, but no torrent name has one.
    assert_eq!(
        relative("a\\b", UNIX),
        Err(component_error(0, "a\\b", PathProblem::Separator))
    );
    assert_eq!(
        relative("a\0b", UNIX),
        Err(component_error(0, "a\0b", PathProblem::Nul))
    );
}

#[test]
fn relative_paths_on_windows() {
    for ok in ["a", "a/b", "a/b/c.txt", "_CON/x", "C_/x", ".pad/12"] {
        assert_eq!(relative(ok, WINDOWS), Ok(()), "{ok:?}");
    }
    assert_eq!(relative("", WINDOWS), Err(PathEscape::Empty));
    // Absolute, with either separator.
    assert_eq!(relative("/x", WINDOWS), Err(PathEscape::Absolute));
    assert_eq!(relative("\\x", WINDOWS), Err(PathEscape::Absolute));
    assert_eq!(
        relative("\\\\server\\share\\x", WINDOWS),
        Err(PathEscape::Absolute)
    );
    assert_eq!(relative("\\\\?\\C:\\x", WINDOWS), Err(PathEscape::Absolute));
    assert_eq!(relative("//?/C:/x", WINDOWS), Err(PathEscape::Absolute));
    // Drive prefixes.
    assert_eq!(
        relative("C:\\x", WINDOWS),
        Err(component_error(0, "C:", PathProblem::DrivePrefix))
    );
    assert_eq!(
        relative("C:/x", WINDOWS),
        Err(component_error(0, "C:", PathProblem::DrivePrefix))
    );
    assert_eq!(
        relative("C:foo", WINDOWS),
        Err(component_error(0, "C:foo", PathProblem::DrivePrefix))
    );
    assert_eq!(
        relative("a/C:", WINDOWS),
        Err(component_error(1, "C:", PathProblem::DrivePrefix))
    );
    // Backslash is a separator: `..` hides behind it.
    assert_eq!(
        relative("a\\..\\b", WINDOWS),
        Err(component_error(1, "..", PathProblem::ParentDir))
    );
    assert_eq!(
        relative("..\\b", WINDOWS),
        Err(component_error(0, "..", PathProblem::ParentDir))
    );
    assert_eq!(
        relative("a/bc:stream", WINDOWS),
        Err(component_error(1, "bc:stream", PathProblem::ForbiddenChar))
    );
    assert_eq!(
        relative("x/CON.txt", WINDOWS),
        Err(component_error(
            1,
            "CON.txt",
            PathProblem::ReservedDeviceName
        ))
    );
    assert_eq!(
        relative("x/y.", WINDOWS),
        Err(component_error(1, "y.", PathProblem::TrailingDotOrSpace))
    );
    assert_eq!(
        relative("a/b/./c", WINDOWS),
        Err(component_error(2, ".", PathProblem::CurrentDir))
    );
}

#[test]
fn escapes_root_joins_lexically() {
    let root = Path::new("/srv/out");
    for windows in [UNIX, WINDOWS] {
        assert_eq!(escapes_root(root, Path::new("a/b.txt"), windows), None);
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "..",
            ".",
            "a//b",
            "a/\0",
        ] {
            assert!(
                escapes_root(root, Path::new(bad), windows).is_some(),
                "{bad:?} windows={windows}"
            );
        }
    }
    assert_eq!(escapes_root(root, Path::new("C:x"), UNIX), None);
    assert_eq!(
        escapes_root(root, Path::new("C:x"), WINDOWS),
        Some(component_error(0, "C:x", PathProblem::DrivePrefix))
    );
    assert_eq!(
        escapes_root(root, Path::new("\\\\?\\C:\\x"), WINDOWS),
        Some(PathEscape::Absolute)
    );
    // The platform this runs on has to read the path as plain names too, whatever the flag.
    #[cfg(unix)]
    assert_eq!(
        escapes_root(root, Path::new("/abs"), WINDOWS),
        Some(PathEscape::Absolute)
    );
    #[cfg(windows)]
    {
        assert_eq!(
            escapes_root(root, Path::new("C:\\x"), UNIX),
            Some(PathEscape::NotPlain)
        );
        assert_eq!(
            escapes_root(root, Path::new("C:x"), UNIX),
            Some(PathEscape::NotPlain)
        );
    }
}

/// The platform's own joining agrees with the check: nothing the check accepts can end up
/// outside the root, however it is joined.
#[test]
fn accepted_paths_stay_below_the_root_when_joined() {
    let root = Path::new("/srv/out");
    for name in every_name().iter().take(30_000) {
        for windows in [UNIX, WINDOWS] {
            // One component, and two.
            for relative in [name.clone(), format!("d/{name}"), format!("{name}/d")] {
                if escapes_root(root, Path::new(&relative), windows).is_none() {
                    let joined = root.join(&relative);
                    assert!(joined.starts_with(root), "{relative:?}");
                    assert!(
                        joined
                            .strip_prefix(root)
                            .unwrap()
                            .components()
                            .all(|c| matches!(c, std::path::Component::Normal(_))),
                        "{relative:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn folder_of_a_torrent() {
    let folder = |name: &str, windows| folder_path(name, windows).map(|p| p.display().to_string());
    assert_eq!(folder("Album", UNIX), Ok("Album".to_owned()));
    assert_eq!(
        folder("a/b", UNIX),
        Ok(PathBuf::from("a/b").display().to_string())
    );
    // A backslash is a name character where it is not a separator.
    assert_eq!(folder("a\\b", UNIX), Ok("a\\b".to_owned()));
    assert_eq!(folder("C:", UNIX), Ok("C:".to_owned()));
    assert_eq!(folder("CON", UNIX), Ok("CON".to_owned()));
    // Windows: separators of both kinds, and the platform rewrites.
    assert_eq!(
        folder("a\\b", WINDOWS),
        Ok(PathBuf::from("a/b").display().to_string())
    );
    assert_eq!(folder("C:", WINDOWS), Ok("C_".to_owned()));
    assert_eq!(folder("CON", WINDOWS), Ok("_CON".to_owned()));
    assert_eq!(folder("Album ", WINDOWS), Ok("Album_".to_owned()));
    for windows in [UNIX, WINDOWS] {
        for bad in ["", "..", ".", "../x", "a/..", "/etc", "a//b", "./a", "a\0"] {
            let err = folder_path(bad, windows).unwrap_err();
            assert_eq!(err.name, bad);
            assert!(err.problem.is_structural(), "{bad:?} {err}");
        }
    }
    assert_eq!(
        folder_path("a\\..", WINDOWS).unwrap_err().problem,
        PathProblem::ParentDir
    );
    assert_eq!(
        folder_path("\\Windows", WINDOWS).unwrap_err().problem,
        PathProblem::Empty
    );
}
