//! A command, read once for all the rules.

use std::cell::OnceCell;
use std::rc::Rc;

use cmdfacts::Script;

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

    /// Which of its texts are code of another language.
    pub(crate) fn codes(&self) -> Rc<Codes> {
        let codes = || Rc::new(Codes::of(&self.script, self.text));
        self.codes.get_or_init(codes).clone()
    }
}
