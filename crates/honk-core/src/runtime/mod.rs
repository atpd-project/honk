mod cli;
mod gateway;
mod process;

pub use cli::{
    AdminCommand, ClashCommand, Cli, ConfigCommand, ConfigStore, handle_clash_command,
    handle_clash_command_with_native, preload_startup_btf,
};
pub(crate) use gateway::report_runtime_admission_error;
pub use gateway::*;
#[cfg(test)]
pub(crate) use gateway::{
    RotatingLogFile, open_state_db, prepare_nfqueue_startup, prepare_runtime_data_dir,
    prepare_runtime_data_dir_with_fallback,
};
pub(crate) use process::*;

#[cfg(test)]
#[path = "../startup_lifecycle_tests.rs"]
mod startup_lifecycle_tests;
