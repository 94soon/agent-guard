//! Each rule answers for one reason to block.

pub(crate) mod code_place;
pub(crate) mod code_text;
mod env_reads;
pub mod guard_config;
mod js_code;
mod known_js;
mod known_program;
mod program_text;
pub mod protected_file;
pub mod read_again;
pub mod secret_command;
mod shell_text;
