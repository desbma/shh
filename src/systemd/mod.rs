//! Systemd code

mod config;
mod journal;
mod options;
mod resolver;
mod service;
mod version;

use std::path::Path;

pub(crate) use self::{
    journal::{JournalCursor, ResolvedOptions},
    options::{
        ListOptionValue, OptionContext, OptionDescription, OptionWithValue, ProcessPrivileges,
        build_options,
    },
    resolver::resolve,
    service::Service,
    version::{KernelVersion, SystemdVersion},
};
use crate::systemd::service::InvocationId;

#[derive(Debug, Clone, Default, Eq, PartialEq, clap::ValueEnum, strum::Display)]
#[strum(serialize_all = "snake_case")]
pub(crate) enum InstanceKind {
    #[default]
    System,
    User,
}

impl InstanceKind {
    pub(crate) fn to_cmd_args(&self) -> Vec<String> {
        vec!["-i".to_owned(), self.to_string()]
    }
}

/// Line starting or ending an options block, with or without the invocation of the command reporting them
fn option_output_line(options: &str, start: bool, invocation: Option<&InvocationId>) -> String {
    let boundary = if start { "Start" } else { "End" };
    if let Some(invocation) = invocation {
        format!("-------- {boundary} of suggested {options} options for {invocation} --------")
    } else {
        format!("-------- {boundary} of suggested {options} options --------")
    }
}

pub(crate) fn start_option_output_line(invocation: Option<&InvocationId>) -> String {
    option_output_line("service", true, invocation)
}

pub(crate) fn end_option_output_line(invocation: Option<&InvocationId>) -> String {
    option_output_line("service", false, invocation)
}

pub(crate) fn start_container_option_output_line(invocation: Option<&InvocationId>) -> String {
    option_output_line("container", true, invocation)
}

pub(crate) fn end_container_option_output_line(invocation: Option<&InvocationId>) -> String {
    option_output_line("container", false, invocation)
}

pub(crate) fn report_options(opts: Vec<OptionWithValue<&'static str>>) {
    // Report (not through logging facility because we may need to parse it back from service logs)
    let invocation = InvocationId::from_env();
    println!("{}", start_option_output_line(invocation.as_ref()));
    for opt in opts {
        println!("{opt}");
    }
    println!("{}", end_option_output_line(invocation.as_ref()));
}

/// Report podman-native options for the [Container] section of a Quadlet unit, empty options are not reported
pub(crate) fn report_container_options(
    opts: Vec<OptionWithValue<&'static str>>,
    source_path: &Path,
) {
    if opts.is_empty() {
        return;
    }
    let invocation = InvocationId::from_env();
    println!(
        "{}",
        start_container_option_output_line(invocation.as_ref())
    );
    for opt in opts {
        println!("{opt}");
    }
    println!("{}", end_container_option_output_line(invocation.as_ref()));
    log::info!("Add the container options above to the [Container] section of {source_path:?}");
}
