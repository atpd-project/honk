mod cli;
mod gateway;
mod process;

pub use cli::{
    AdminCommand, ClashCommand, Cli, ConfigCommand, ConfigStore, handle_clash_command,
    handle_clash_command_with_native, preload_startup_btf,
};
pub(crate) use gateway::report_runtime_admission_error;
#[cfg(all(test, feature = "clash-api"))]
pub(crate) use gateway::startup_clash_mode;
pub use gateway::*;
#[cfg(test)]
pub(crate) use gateway::{
    RotatingLogFile, open_state_db, prepare_nfqueue_startup, prepare_runtime_data_dir,
    prepare_runtime_data_dir_with_fallback,
};
#[cfg(all(test, feature = "ebpf"))]
pub(crate) use process::apply_memlock_rlimit;
#[cfg(test)]
pub(crate) use process::{
    TEST_INSTANCE_LOCK, acquire_instance_lock, acquire_instance_lock_file, publish_instance_pid,
    running_instance_pid,
};

#[cfg(test)]
#[path = "../startup_lifecycle_tests.rs"]
mod startup_lifecycle_tests;
