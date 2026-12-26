//! Systemd option generation and service management

mod config;
mod options;
mod resolver;
mod service;
mod version;

pub(crate) use self::{
    options::{
        ListOptionValue, OptionContext, OptionDescription, ProcessPrivileges, build_options,
        first_unrecognized_option_line,
    },
    resolver::resolve,
    service::Service,
    version::{KernelVersion, SystemdVersion},
};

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

/// Print generated options between marker lines
pub(crate) fn report_options(opts: Vec<options::OptionWithValue>) {
    println!("-------- Start of suggested service options --------");
    for opt in opts {
        println!("{opt}");
    }
    println!("-------- End of suggested service options --------");
}
