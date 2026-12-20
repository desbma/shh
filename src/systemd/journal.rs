//! Systemd unit log handling via `journalctl`

use std::{
    fs,
    io::BufRead as _,
    process::{Command, Stdio},
};

use anyhow::Context as _;
use itertools::Itertools as _;

use crate::systemd::{
    InstanceKind, Service, end_container_option_output_line, end_option_output_line,
    options::OptionWithValue, service::InvocationId, start_container_option_output_line,
    start_option_output_line,
};

pub(crate) struct JournalCursor(String);

/// Options resolved from profile data
#[cfg_attr(test, derive(Debug))]
pub(crate) struct ResolvedOptions {
    /// Systemd options for the service unit
    pub service: Vec<OptionWithValue<String>>,
    /// Podman-native options for the [Container] section of the Quadlet unit the service was generated from
    pub container: Vec<OptionWithValue<String>>,
}

/// Lines of a profiling output reporting resolved options
#[cfg_attr(test, derive(Debug, Default, Eq, PartialEq))]
struct ParsedProfilingOutput {
    service: Vec<String>,
    container: Vec<String>,
}

#[derive(Debug, strum::Display)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(crate) enum IncompleteOutputKind {
    #[strum(to_string = "Missing start marker")]
    MissingStartMarker,
    #[strum(to_string = "Missing stop marker")]
    MissingStopMarker,
}

#[derive(thiserror::Error, Debug)]
pub(crate) enum ProfilingLogError {
    #[error("Incomplete output: {kind}. Current logs:\n{logs}")]
    Incomplete {
        kind: IncompleteOutputKind,
        logs: String,
    },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl JournalCursor {
    pub(crate) fn current() -> anyhow::Result<Self> {
        let tmp_file = tempfile::NamedTempFile::new()?;
        // Note: user instances use the same cursor
        let status = Command::new("journalctl")
            .args([
                "-n",
                "0",
                "--cursor-file",
                tmp_file
                    .path()
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("Invalid temporary filepath"))?,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "journalctl failed: {status}");
        let val = fs::read_to_string(tmp_file.path())?;
        Ok(Self(val))
    }

    pub(crate) fn profiling_result(
        &self,
        service: &Service,
        invocation: &InvocationId,
    ) -> Result<ResolvedOptions, ProfilingLogError> {
        Self::stream_profiling_result(invocation, |journal_match, field| {
            self.service_output(service, journal_match, field)
        })
    }

    /// Get the options reported for an invocation, from the output stream reporting them
    fn stream_profiling_result(
        invocation: &InvocationId,
        service_output: impl Fn(Option<&str>, &str) -> anyhow::Result<Vec<u8>>,
    ) -> Result<ResolvedOptions, ProfilingLogError> {
        // Other commands of the unit may log while options are reported, keep only the reporting command's stream
        let start_marker = start_option_output_line(Some(invocation));
        let lookup = service_output(Some(&format!("MESSAGE={start_marker}")), "_STREAM_ID")?;
        let stream_ids = str::from_utf8(&lookup).context("Failed to read journalctl output")?;
        let stream_id = match stream_ids.lines().at_most_one() {
            Ok(Some(stream_id)) => stream_id,
            Ok(None) => {
                let output = service_output(None, "MESSAGE")?;
                return Err(ProfilingLogError::Incomplete {
                    kind: IncompleteOutputKind::MissingStartMarker,
                    logs: String::from_utf8_lossy(&output).into_owned(),
                });
            }
            Err(_) => {
                return Err(anyhow::anyhow!("Multiple start markers: {stream_ids:?}").into());
            }
        };
        let output = service_output(Some(&format!("_STREAM_ID={stream_id}")), "MESSAGE")?;

        // Parse its output
        let parsed = Self::parse_profiling_result(invocation, &output)?;

        let parse_opts = |lines: &[String]| -> anyhow::Result<Vec<OptionWithValue<String>>> {
            lines
                .iter()
                .map(|l| l.parse::<OptionWithValue<String>>())
                .collect()
        };

        Ok(ResolvedOptions {
            service: parse_opts(&parsed.service)?,
            container: parse_opts(&parsed.container)?,
        })
    }

    /// Get a field of the service's output entries since the cursor, one line per entry
    fn service_output(
        &self,
        service: &Service,
        journal_match: Option<&str>,
        field: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let mut cmd = Command::new("journalctl");
        if matches!(service.instance, InstanceKind::User) {
            cmd.arg("--user");
        }
        let output = cmd
            .args([
                "-o",
                "cat",
                &format!("--output-fields={field}"),
                "--no-tail",
                // Inclusive, as `--after-cursor` skips the first match before systemd 256 when the cursor does not match
                "--cursor",
                self.as_ref(),
                "-u",
                &service.unit_name(),
                // Filter to only stdout/stderr from the service process,
                // excluding systemd's own messages about the unit (e.g. "Deactivated successfully.")
                "_TRANSPORT=stdout",
            ])
            .args(journal_match)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env("LANG", "C")
            .output()
            .context("Failed to start journalctl")?;
        anyhow::ensure!(
            output.status.success(),
            "journalctl failed: {status}",
            status = output.status
        );
        Ok(output.stdout)
    }

    fn parse_profiling_result(
        invocation: &InvocationId,
        stdout: &[u8],
    ) -> Result<ParsedProfilingOutput, ProfilingLogError> {
        let start_marker = start_option_output_line(Some(invocation));
        let end_marker = end_option_output_line(Some(invocation));
        let (has_start_marker, has_end_marker, snippet_lines) =
            Self::parse_block(stdout, &start_marker, &end_marker)?;
        if !has_start_marker {
            return Err(ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: String::from_utf8_lossy(stdout).into_owned(),
            });
        }
        if !has_end_marker {
            return Err(ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStopMarker,
                logs: String::from_utf8_lossy(stdout).into_owned(),
            });
        }

        // Container options of a Quadlet unit are reported in a separate block, absent when profiling a plain service
        let container_start_marker = start_container_option_output_line(Some(invocation));
        let container_end_marker = end_container_option_output_line(Some(invocation));
        let (has_container_start_marker, has_container_end_marker, container_lines) =
            Self::parse_block(stdout, &container_start_marker, &container_end_marker)?;
        if has_container_start_marker && !has_container_end_marker {
            return Err(ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStopMarker,
                logs: String::from_utf8_lossy(stdout).into_owned(),
            });
        }

        Ok(ParsedProfilingOutput {
            service: snippet_lines,
            container: container_lines,
        })
    }

    /// Get the lines between two delimiting markers, with their presence
    fn parse_block(
        stdout: &[u8],
        start_marker: &str,
        end_marker: &str,
    ) -> Result<(bool, bool, Vec<String>), ProfilingLogError> {
        let mut has_start_marker = false;
        let mut has_end_marker = false;
        let lines: Vec<_> = stdout
            .lines()
            // Filter out delimiting lines while letting errors bubble up
            .skip_while(|r| r.as_ref().is_ok_and(|l| l != start_marker))
            .inspect(|_| {
                has_start_marker = true;
            })
            .skip(1)
            .inspect(|r| {
                if r.as_ref().is_ok_and(|l| l == end_marker) {
                    has_end_marker = true;
                }
            })
            .take_while(|r| r.as_ref().map_or(true, |l| l != end_marker))
            .collect::<Result<_, _>>()
            .context("Failed to read journactl output")?;
        Ok((has_start_marker, has_end_marker, lines))
    }
}

impl AsRef<str> for JournalCursor {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

#[cfg(test)]
impl Eq for ProfilingLogError {}

#[cfg(test)]
impl PartialEq for ProfilingLogError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Incomplete { kind: k1, logs: l1 }, Self::Incomplete { kind: k2, logs: l2 }) => {
                k1 == k2 && l1 == l2
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_invocation() -> InvocationId {
        "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8".parse().unwrap()
    }

    #[test]
    fn parse_valid_single_option() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let stdout = format!("{start}\nProtectHome=yes\n{end}\n");

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(
            result,
            ParsedProfilingOutput {
                service: vec!["ProtectHome=yes".to_owned()],
                container: Vec::new(),
            }
        );
    }

    #[test]
    fn parse_valid_multiple_options() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let stdout =
            format!("{start}\nProtectHome=yes\nProtectSystem=strict\nNoNewPrivileges=yes\n{end}\n");

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(
            result,
            ParsedProfilingOutput {
                service: vec![
                    "ProtectHome=yes".to_owned(),
                    "ProtectSystem=strict".to_owned(),
                    "NoNewPrivileges=yes".to_owned(),
                ],
                container: Vec::new(),
            }
        );
    }

    #[test]
    fn parse_empty_options() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let stdout = format!("{start}\n{end}\n");

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(result, ParsedProfilingOutput::default());
    }

    #[test]
    fn parse_missing_start_marker() {
        let invocation = make_invocation();
        let end = end_option_output_line(Some(&invocation));
        let stdout = format!("some random log\n{end}\n");

        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: stdout,
            }
        );
    }

    #[test]
    fn parse_missing_end_marker() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let stdout = format!("{start}\nProtectHome=yes\n");

        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStopMarker,
                logs: stdout,
            }
        );
    }

    #[test]
    fn parse_missing_both_markers() {
        let invocation = make_invocation();
        let stdout = "some random log line\nanother line\n";

        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: stdout.to_owned(),
            }
        );
    }

    #[test]
    fn parse_empty_stdout() {
        let invocation = make_invocation();

        let err = JournalCursor::parse_profiling_result(&invocation, b"").unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: String::new(),
            }
        );
    }

    #[test]
    fn parse_ignores_lines_before_start_marker() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let stdout =
            format!("Started service foo\nSome log line\n{start}\nProtectHome=yes\n{end}\n");

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(result.service, vec!["ProtectHome=yes".to_owned()]);
        assert!(result.container.is_empty());
    }

    #[test]
    fn parse_ignores_lines_after_end_marker() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let stdout = format!("{start}\nProtectHome=yes\n{end}\nStopped service foo\nMore logs\n");

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(result.service, vec!["ProtectHome=yes".to_owned()]);
        assert!(result.container.is_empty());
    }

    #[test]
    fn parse_with_surrounding_log_lines() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let stdout = format!(
            "Started service\nLog before\n{start}\nProtectHome=yes\nNoNewPrivileges=yes\n{end}\nStopped service\nLog after\n"
        );

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(
            result.service,
            vec![
                "ProtectHome=yes".to_owned(),
                "NoNewPrivileges=yes".to_owned()
            ]
        );
        assert!(result.container.is_empty());
    }

    #[test]
    fn parse_wrong_invocation_id_missing_start() {
        let invocation = make_invocation();
        let other_invocation: InvocationId = "00000000000000000000000000000001".parse().unwrap();
        let start = start_option_output_line(Some(&other_invocation));
        let end = end_option_output_line(Some(&other_invocation));
        let stdout = format!("{start}\nProtectHome=yes\n{end}\n");

        // Markers with a different invocation ID are not recognized
        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: stdout,
            }
        );
    }

    #[test]
    fn parse_error_logs_contain_stdout() {
        let invocation = make_invocation();
        let stdout = "line one\nline two\n";

        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: stdout.to_owned(),
            }
        );
    }

    #[test]
    fn parse_start_marker_without_end_preserves_lines() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let stdout = format!("{start}\nOptionA=val\nOptionB=val\n");

        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStopMarker,
                logs: stdout,
            }
        );
    }

    #[test]
    fn stream_profiling_result_missing_start_marker() {
        let invocation = make_invocation();
        let err = JournalCursor::stream_profiling_result(&invocation, |journal_match, _| {
            Ok(if journal_match.is_some() {
                ""
            } else {
                "Starting\n"
            }
            .into())
        })
        .unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStartMarker,
                logs: "Starting\n".to_owned(),
            }
        );
    }

    #[test]
    fn stream_profiling_result_multiple_start_markers() {
        let invocation = make_invocation();
        let err = JournalCursor::stream_profiling_result(&invocation, |_, _| Ok("a\nb\n".into()))
            .unwrap_err();
        assert_eq!(err.to_string(), r#"Multiple start markers: "a\nb\n""#);
    }

    #[test]
    fn stream_profiling_result_reporting_stream_only() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let lookup = format!("MESSAGE={start}");
        let opts = JournalCursor::stream_profiling_result(&invocation, |journal_match, field| {
            Ok(match (journal_match, field) {
                (Some(m), "_STREAM_ID") if m == lookup => "a\n".to_owned(),
                (Some("_STREAM_ID=a"), "MESSAGE") => format!("{start}\nProtectHome=yes\n{end}\n"),
                // Another command of the unit logging between the markers
                _ => format!("{start}\nProtectHome=yes\nOther log\n{end}\n"),
            }
            .into_bytes())
        })
        .unwrap();
        assert_eq!(
            opts.service,
            ["ProtectHome=yes"
                .parse::<OptionWithValue<String>>()
                .unwrap()]
        );
        assert!(opts.container.is_empty());
    }

    #[test]
    fn parse_valid_container_options() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let container_start = start_container_option_output_line(Some(&invocation));
        let container_end = end_container_option_output_line(Some(&invocation));
        let stdout = format!(
            "{start}\nSocketBindDeny=ipv4:udp\n{end}\n{container_start}\nDropCapability=CAP_MKNOD\n{container_end}\n"
        );

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(result.service, vec!["SocketBindDeny=ipv4:udp".to_owned()]);
        assert_eq!(
            result.container,
            vec!["DropCapability=CAP_MKNOD".to_owned()]
        );
    }

    #[test]
    fn parse_empty_container_options() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let container_start = start_container_option_output_line(Some(&invocation));
        let container_end = end_container_option_output_line(Some(&invocation));
        let stdout =
            format!("{start}\nProtectHome=yes\n{end}\n{container_start}\n{container_end}\n");

        let result = JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap();
        assert_eq!(result.service, vec!["ProtectHome=yes".to_owned()]);
        assert!(result.container.is_empty());
    }

    #[test]
    fn parse_missing_container_end_marker() {
        let invocation = make_invocation();
        let start = start_option_output_line(Some(&invocation));
        let end = end_option_output_line(Some(&invocation));
        let container_start = start_container_option_output_line(Some(&invocation));
        let stdout = format!(
            "{start}\nProtectHome=yes\n{end}\n{container_start}\nDropCapability=CAP_MKNOD\n"
        );

        // A started container block without its end marker is incomplete, like the service options block
        let err =
            JournalCursor::parse_profiling_result(&invocation, stdout.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            ProfilingLogError::Incomplete {
                kind: IncompleteOutputKind::MissingStopMarker,
                logs: stdout,
            }
        );
    }
}
