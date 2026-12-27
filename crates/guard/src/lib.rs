//! Decides whether a tool call may reveal a secret.
//!
//! A command is read once, by `cmdfacts`, and judged by the tree alone. Every
//! check that cannot be finished ends as a block, never as a pass.

mod lists;
mod matcher;
mod names;
mod rules;
#[cfg(test)]
mod tests;
mod world;

pub use lists::Lists;
pub use rules::{guard_config, protected_file};
pub use world::World;
