//! Goes through a tree without regard to depth.

use crate::tree::*;

/// What stands somewhere in a tree.
pub enum Item<'a> {
    /// Commands and what stands between them.
    Nodes(&'a [Node]),
    Piece(&'a Piece),
}

/// Gives `each` every list of nodes and every piece of a word below `script`,
/// with the text they are read over.
pub fn visit<'a>(script: &'a Script, around: &'a [u8], each: &mut dyn FnMut(Item<'a>, &'a [u8])) {
    let text = script.text.as_deref().unwrap_or(around);
    nodes(&script.nodes, text, each);
}

fn nodes<'a>(list: &'a [Node], text: &'a [u8], each: &mut dyn FnMut(Item<'a>, &'a [u8])) {
    each(Item::Nodes(list), text);
    for node in list {
        match &node.kind {
            Kind::Word(one) => word(one, text, each),
            Kind::Redirect(redirect) => word(&redirect.target, text, each),
            Kind::Body(body) => {
                word(&body.text, text, each);
                if let Some(script) = &body.script {
                    visit(script, text, each);
                }
            }
            Kind::Command(command) => nodes(&command.nodes, text, each),
            Kind::Compound(_, inner) => nodes(inner, text, each),
            Kind::Blank | Kind::Comment | Kind::Operator | Kind::Keyword | Kind::Unread(_) => {}
        }
    }
}

fn word<'a>(word: &'a Word, text: &'a [u8], each: &mut dyn FnMut(Item<'a>, &'a [u8])) {
    if let Some(script) = &word.script {
        visit(script, text, each);
    }
    pieces(&word.pieces, text, each);
}

fn pieces<'a>(list: &'a [Piece], text: &'a [u8], each: &mut dyn FnMut(Item<'a>, &'a [u8])) {
    for piece in list {
        each(Item::Piece(piece), text);
        match &piece.part {
            Part::Param(_, inner) | Part::Arithmetic(inner) => pieces(inner, text, each),
            Part::Code(script) => visit(script, text, each),
            Part::Array(list) => nodes(list, text, each),
            _ => {}
        }
    }
}
