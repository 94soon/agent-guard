//! One reading of a command, for all the rules.

use std::cell::OnceCell;
use std::rc::Rc;

use cmdfacts::{Item, Kind, Script, visit};

use crate::lists::Lists;
use crate::rules::code_text::Codes;
use crate::world::World;

pub struct Reading<'a> {
    pub text: &'a [u8],
    pub script: Script,
    pub world: &'a World<'a>,
    pub lists: &'a Lists,
    codes: OnceCell<Rc<Codes>>,
}

impl<'a> Reading<'a> {
    pub fn new(text: &'a [u8], world: &'a World<'a>, lists: &'a Lists) -> Self {
        Reading {
            text,
            script: world.read(text),
            world,
            lists,
            codes: OnceCell::new(),
        }
    }

    /// The command as it is if `trap`, `source`, a new PATH and the like change
    /// nothing that a name runs, where one of them may have. What a command does
    /// with its words is known only then.
    pub(crate) fn as_named(&self) -> Option<Reading<'a>> {
        let mut trusted = true;
        visit(&self.script, self.text, &mut |item, _| {
            if let Item::Nodes(nodes) = item {
                trusted &= nodes
                    .iter()
                    .all(|node| !matches!(&node.kind, Kind::Command(command) if !command.trusted));
            }
        });
        (!trusted).then(|| Reading {
            script: self.world.read_with(self.text, true),
            codes: OnceCell::new(),
            ..*self
        })
    }

    /// Which of its texts are code of another language.
    pub(crate) fn codes(&self) -> Rc<Codes> {
        let codes = || Rc::new(Codes::of(&self.script, self.text));
        self.codes.get_or_init(codes).clone()
    }
}
