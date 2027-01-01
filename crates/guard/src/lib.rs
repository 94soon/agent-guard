//! Decides whether a tool call may reveal a secret.
//!
//! A command is read by `cmdfacts`, and the tree tells what each word does. Where
//! shells read a text in different ways, or expand it once more, that form is read
//! too and judged by the same rules. Every check that cannot be finished ends as a
//! block, never as a pass.

pub mod added;
mod allow;
mod block;
mod changes;
mod files;
mod folders;
mod gate;
mod guard;
mod held;
mod lists;
mod lockfile;
pub mod mask;
mod matcher;
mod memory;
mod names;
mod prompt;
mod reading;
mod repository;
mod rules;
pub mod running;
pub mod secrets;
mod sha256;
mod starts;
#[cfg(test)]
mod tests;
mod tools;
pub mod view;
mod world;

pub use block::{Block, Host, Reason};
pub use files::{Searched, in_files};
pub use gate::changed::in_changes;
pub use gate::in_index;
pub use guard::{Change, Guard};
pub use lists::{Lists, Patterns};
pub use memory::Memory;
pub use rules::secret_command::names_secret;
pub use world::World;
