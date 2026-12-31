//! Reads a shell command once, into a tree that says what each word is: its
//! value where the text gives it, the role it has for its program, and the folder
//! the program runs in.
//!
//! This crate starts no process and knows nothing of what a caller protects. What
//! it cannot follow stays in the tree as [`Kind::Unread`], [`Fact::Unread`] or
//! [`Role::Unknown`], so a caller can decide on the text that is left.

pub mod braces;
mod cwd;
mod facts;
pub mod glob;
pub mod jq;
pub mod output;
pub mod quote;
pub mod roles;
pub mod text;
mod tree;
mod visit;

#[cfg(test)]
mod tests;

pub use cwd::{Cwd, Disk, Made, clean, walk};
pub use facts::{
    Value, World, assigns, enters, is_each, is_inert, literal, makes, names_in, words_of,
};
pub use roles::{Role, can_open, has_option, is_listed, redirect_opens, takes_next};
pub use tree::{
    Body, Command, Fact, Kind, Node, Part, Piece, Quote, Redirect, Script, Shape, Span, Why, Word,
};
pub use visit::{Item, visit};

/// Reads `text` as the shell in `world` would. The tree covers the whole text.
pub fn read(text: &[u8], world: &World<'_>) -> Script {
    let mut script = tree::read(text);
    facts::add(&mut script, text, world);
    script
}
