//! Systemd unit configuration

use std::str;

use anyhow::Context as _;

/// Unit configuration whitespace characters
const WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];
/// UTF-8 byte order mark
const BOM: &[u8] = b"\xef\xbb\xbf";
/// Characters systemd forbids in section names, besides control characters
const SECTION_NAME_FORBIDDEN_CHARS: [char; 6] = ['\\', '"', '\'', '*', '?', '['];
/// Command prefix running the command line through a shell, since systemd 258
const SHELL_PREFIX: char = '|';

/// Command of an `Exec*=` value, with its words as written in the unit file
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub(crate) struct ExecCommand {
    /// Prefix characters other than `@`, in source order
    pub prefixes: String,
    /// Word of the program
    pub program: String,
    /// Word of `argv[0]`, given with the `@` prefix
    pub argv0: Option<String>,
    /// Words of the arguments
    pub args: Vec<String>,
}

/// Unit section and its key/value assignments
struct Section {
    name: String,
    assignments: Vec<(String, String)>,
}

/// Unit configuration, as sections in load order
#[derive(Default)]
pub(crate) struct UnitConfig(Vec<Section>);

impl UnitConfig {
    /// Parse a unit file and append its sections, following systemd's `config_parse()`
    ///
    /// On error, the lines before the failing one stay applied.
    pub(crate) fn add_file(&mut self, content: &[u8]) -> anyhow::Result<()> {
        let mut in_section = false;
        let mut logical_line = Vec::new();
        for line in content.split(|&b| b == b'\n') {
            // Comment lines are ignored, even within a continuation
            let first_char = line.iter().find(|&&b| !WHITESPACE.contains(&char::from(b)));
            if matches!(first_char, Some(b'#' | b';')) {
                continue;
            }
            logical_line.extend_from_slice(line.strip_prefix(BOM).unwrap_or(line));
            let trailing_backslashes = logical_line
                .iter()
                .rev()
                .take_while(|&&b| b == b'\\')
                .count();
            if trailing_backslashes.is_multiple_of(2) {
                self.parse_line(&logical_line, &mut in_section)?;
                logical_line.clear();
            } else {
                // Continuation, trailing '\' becomes a space
                logical_line.pop();
                logical_line.push(b' ');
            }
        }
        self.parse_line(&logical_line, &mut in_section)
    }

    /// Parse a line with its continuations joined, following systemd's `parse_line()`
    fn parse_line(&mut self, line: &[u8], in_section: &mut bool) -> anyhow::Result<()> {
        let line = str::from_utf8(line)?.trim_matches(WHITESPACE);
        if let Some(header) = line.strip_prefix('[') {
            let name = header
                .strip_suffix(']')
                .filter(|name| {
                    !name.is_empty()
                        && !name.contains(|c: char| {
                            c.is_ascii_control() || SECTION_NAME_FORBIDDEN_CHARS.contains(&c)
                        })
                })
                .with_context(|| format!("Invalid section header {line:?}"))?;
            self.0.push(Section {
                name: name.to_owned(),
                assignments: Vec::new(),
            });
            *in_section = true;
        } else if let (Some(section), Some((key, value))) = (
            // Like systemd, ignore lines without '=', and assignments before the file's first section
            self.0.last_mut().filter(|_| *in_section),
            line.split_once('='),
        ) {
            section.assignments.push((
                key.trim_end_matches(WHITESPACE).to_owned(),
                value.trim_start_matches(WHITESPACE).to_owned(),
            ));
        }
        Ok(())
    }

    /// Get the values of a setting, since its last reset by an empty assignment
    pub(crate) fn values(&self, section: &str, key: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|s| s.name == section)
            .flat_map(|s| &s.assignments)
            .filter(|(k, _)| k == key)
            .fold(Vec::new(), |mut vals, (_, v)| {
                // Handles lines that reset previously set options
                if v.is_empty() {
                    vals.clear();
                } else {
                    vals.push(v.as_str());
                }
                vals
            })
    }

    /// Get the last value of a setting that parses as a boolean, following systemd's `parse_boolean()`
    pub(crate) fn boolean(&self, section: &str, key: &str) -> Option<bool> {
        // Unlike list settings, an empty assignment is an invalid value, not a reset
        self.0
            .iter()
            .filter(|s| s.name == section)
            .flat_map(|s| &s.assignments)
            .filter(|(k, _)| k == key)
            .rev()
            .find_map(|(_, value)| match value.to_ascii_lowercase().as_str() {
                // Values meaning true
                "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
                // Values meaning false
                "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
                _ => None,
            })
    }
}

/// Parse an `Exec*=` value into its commands, following systemd's `config_parse_exec()`
pub(crate) fn exec_commands(value: &str) -> anyhow::Result<Vec<ExecCommand>> {
    raw_words(value)?
        .split(|word| word == ";")
        .filter_map(|words| {
            let (first, others) = words.split_first()?;
            Some(
                exec_command(first, others).with_context(|| {
                    format!("Invalid command {command:?}", command = words.join(" "))
                }),
            )
        })
        .collect()
}

/// Build a command from its raw words, reading the prefixes of its first word
fn exec_command(first: &str, others: &[String]) -> anyhow::Result<ExecCommand> {
    // Prefixes follow the opening quote of the first word
    let (quote, word) = first.split_at(usize::from(first.starts_with(['"', '\''])));
    let mut prefixes = String::new();
    for c in word.chars() {
        match c {
            '-' | ':' | '@' if !prefixes.contains(c) => (),
            '+' if !prefixes.contains(['+', '!']) => (),
            '!' if !prefixes.contains('+') && prefixes.matches('!').count() < 2 => (),
            SHELL_PREFIX => anyhow::bail!("Unsupported {SHELL_PREFIX:?} prefix"),
            _ => break,
        }
        prefixes.push(c);
    }
    let (_, program) = word.split_at(prefixes.len());
    let (argv0, args) = if prefixes.contains('@') {
        let (argv0, args) = others
            .split_first()
            .context("Missing argv[0] after the '@' prefix")?;
        (Some(argv0.to_owned()), args)
    } else {
        (None, others)
    };
    Ok(ExecCommand {
        prefixes: prefixes.replace('@', ""),
        program: format!("{quote}{program}"),
        argv0,
        args: args.to_vec(),
    })
}

/// Split a value into raw words at whitespace outside quotes, following systemd's `extract_first_word()`
pub(crate) fn raw_words(value: &str) -> anyhow::Result<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if quote.is_none() && WHITESPACE.contains(&c) {
            words.extend(word.take());
            continue;
        }
        let current = word.get_or_insert_default();
        current.push(c);
        match c {
            // Escapes the next character, quoted or not
            '\\' => current.extend(chars.next()),
            '"' | '\'' if quote.is_none() => quote = Some(c),
            _ if quote == Some(c) => quote = None,
            _ => (),
        }
    }
    anyhow::ensure!(quote.is_none(), "Unbalanced quoting in {value:?}");
    words.extend(word);
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &[u8]) -> UnitConfig {
        let mut config = UnitConfig::default();
        config.add_file(content).unwrap();
        config
    }

    #[test]
    fn values_whitespace() {
        let config = parse(
            b"[Service]\n\tExecStart = /bin/foo \t\nExecStartPre=/bin/sh -c \"a \\\n    b\"\nType\xc2\xa0=simple\n",
        );
        assert_eq!(config.values("Service", "ExecStart"), vec!["/bin/foo"]);
        assert_eq!(
            config.values("Service", "ExecStartPre"),
            vec!["/bin/sh -c \"a      b\""]
        );
        assert_eq!(config.values("Service", "Type"), Vec::<&str>::new());
    }

    #[test]
    fn values_reset() {
        let config = parse(
            b"[Service]\nblah=a\nblah=b\nblah=\nblah=c\nblih=e\nbloh=f\nblah=d\nbluh=a\nbluh = \n",
        );
        assert_eq!(config.values("Service", "blah"), vec!["c", "d"]);
        assert_eq!(config.values("Service", "bluh"), Vec::<&str>::new());
    }

    #[test]
    fn values_multiline() {
        let config = parse(
            br#"[Service]
ExecStartPre=/bin/sh -c "[ ! -e /usr/bin/galera_recovery ] && VAR= || \
VAR=`cd /usr/bin/..; /usr/bin/galera_recovery`; [ $? -eq 0 ] \
&& systemctl set-environment _WSREP_START_POSITION=$VAR || exit 1"
"#,
        );
        assert_eq!(
            config.values("Service", "ExecStartPre"),
            vec![
                r#"/bin/sh -c "[ ! -e /usr/bin/galera_recovery ] && VAR= ||  VAR=`cd /usr/bin/..; /usr/bin/galera_recovery`; [ $? -eq 0 ]  && systemctl set-environment _WSREP_START_POSITION=$VAR || exit 1""#
            ]
        );
        assert_eq!(
            parse(b"[Service]\nA=1\\\\\nA=2\n").values("Service", "A"),
            vec![r"1\\", "2"]
        );
        assert_eq!(parse(b"[Service]\nA=1\\").values("Service", "A"), vec!["1"]);
    }

    #[test]
    fn boolean_last_valid_value() {
        for (content, expected) in [
            ("", None),
            ("A=yes\n", Some(true)),
            ("A=On\nA=0\n", Some(false)),
            ("A=F\nA=T\n", Some(true)),
            ("A=y\nA=maybe\n", Some(true)),
            ("A=maybe\n", None),
            ("A=n\nA=\n", Some(false)),
            ("A=no\n[Service]\nA=On\nB=no\n[Unit]\nA=no\n", Some(true)),
        ] {
            assert_eq!(
                parse(format!("[Service]\n{content}").as_bytes()).boolean("Service", "A"),
                expected
            );
        }
    }

    #[test]
    fn values_sections() {
        let config = parse(
            b"ExecStart=/bin/a\n[Unit]\nExecStart=/bin/b\n  [Service]  \nExecStart=/bin/c\n[X-Container]\nExecStart=/bin/d\n[Service]\nExecStart=/bin/e\n",
        );
        assert_eq!(
            config.values("Service", "ExecStart"),
            vec!["/bin/c", "/bin/e"]
        );
    }

    #[test]
    fn values_bom() {
        let config = parse(b"\xef\xbb\xbf[Service]\nExecStart=/bin/foo\n");
        assert_eq!(config.values("Service", "ExecStart"), vec!["/bin/foo"]);
    }

    #[test]
    fn add_file_headerless_dropin() {
        let mut config = parse(b"[Service]\nExecStart=/bin/true\n");
        config
            .add_file(b"ExecStart=\nExecStart=/bin/false\n")
            .unwrap();
        assert_eq!(config.values("Service", "ExecStart"), vec!["/bin/true"]);
    }

    #[test]
    fn add_file_invalid_utf8() {
        let mut config = UnitConfig::default();
        assert!(
            config
                .add_file(b"[Service]\nExecStart=/bin/a\nEnvironment=A=\xff\nExecStart=/bin/b\n")
                .is_err()
        );
        assert_eq!(config.values("Service", "ExecStart"), vec!["/bin/a"]);
    }

    #[test]
    fn add_file_invalid_section_header() {
        for header in [
            "[Service",
            "[]",
            "[X-\"Metadata\"]",
            "[A\\B]",
            "[A*]",
            "[A\tB]",
        ] {
            let mut config = UnitConfig::default();
            assert!(
                config
                    .add_file(
                        format!("[Service]\nExecStart=/bin/a\n{header}\nExecStart=/bin/b\n")
                            .as_bytes()
                    )
                    .is_err()
            );
            assert_eq!(config.values("Service", "ExecStart"), vec!["/bin/a"]);
        }
    }

    fn command(prefixes: &str, program: &str, argv0: Option<&str>, args: &[&str]) -> ExecCommand {
        ExecCommand {
            prefixes: prefixes.to_owned(),
            program: program.to_owned(),
            argv0: argv0.map(str::to_owned),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    #[test]
    fn exec_commands_prefixes() {
        for (value, expected) in [
            ("-:!!/bin/a b", command("-:!!", "/bin/a", None, &["b"])),
            (
                "@-/bin/sh \"-my sh\" -c x",
                command("-", "/bin/sh", Some("\"-my sh\""), &["-c", "x"]),
            ),
            (
                "\"-@/bin/my prog\" name a",
                command("-", "\"/bin/my prog\"", Some("name"), &["a"]),
            ),
            ("-+/bin/a", command("-+", "/bin/a", None, &[])),
            ("+-/bin/a", command("+-", "/bin/a", None, &[])),
            ("--/bin/a", command("-", "-/bin/a", None, &[])),
            ("+!/bin/a", command("+", "!/bin/a", None, &[])),
            ("!-!!/bin/a", command("!-!", "!/bin/a", None, &[])),
        ] {
            assert_eq!(exec_commands(value).unwrap(), vec![expected]);
        }
    }

    #[test]
    fn exec_commands_separators() {
        assert_eq!(
            exec_commands("; /bin/a  x\t; -/bin/b \\; 'q ; r' \"s\\\" ;\" ;").unwrap(),
            vec![
                command("", "/bin/a", None, &["x"]),
                command("-", "/bin/b", None, &["\\;", "'q ; r'", "\"s\\\" ;\""]),
            ]
        );
    }

    #[test]
    fn exec_commands_errors() {
        for value in ["|echo", "-|echo", "@/bin/a", "@/bin/a ; b", "/bin/a 'b"] {
            assert!(exec_commands(value).is_err());
        }
    }

    #[test]
    fn systemd_test_cases() {
        // From systemd's src/test/test-conf-parser.c
        for (input, expected) in [
            ("[Section]\nsetting1=1\n", vec!["1"]),
            ("[Section]\nsetting1=1", vec!["1"]),
            ("\n\n\n\n[Section]\n\n\nsetting1=1", vec!["1"]),
            (
                "[Section]\n[Section]\nsetting1=1\nsetting1=    2 \t\nsetting1=    1\n",
                vec!["1", "2", "1"],
            ),
            (
                "[Section]\n[Section]\nsetting1=1\nsetting1=2\\\n   \nsetting1=1\n",
                vec!["1", "2", "1"],
            ),
            ("[Section]\nsetting1=1\\\n2\\\n3\n", vec!["1 2 3"]),
            (
                "[Section]\n#hogehoge\\\nsetting1=1\\\n2\\\n3\n",
                vec!["1 2 3"],
            ),
            (
                "[Section]\nsetting1=1\\\n#hogehoge\\\n2\\\n3\n",
                vec!["1 2 3"],
            ),
            (
                "[Section]\n   #hogehoge\\\n   setting1=1\\\n2\\\n3\n",
                vec!["1 2 3"],
            ),
            (
                "[Section]\n   setting1=1\\\n   #hogehoge\\\n2\\\n3\n",
                vec!["1 2 3"],
            ),
            ("[Section]\nsetting1=1\\\n2\\\n3\\\n", vec!["1 2 3"]),
            ("[Section]\nsetting1=1\\\\\\\n\\\\2\n", vec!["1\\\\ \\\\2"]),
            (
                "[Section]\nsetting1=2\n[NoWarnSection]\nsetting1=3\n[WarnSection]\nsetting1=3\n[X-Section]\nsetting1=3\n",
                vec!["2"],
            ),
        ] {
            assert_eq!(
                parse(input.as_bytes()).values("Section", "setting1"),
                expected
            );
        }
    }
}
