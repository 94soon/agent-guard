//! A command, read once for all the rules.

use cmdfacts::Script;

use crate::lists::Lists;
use crate::world::World;

pub struct Reading<'a> {
    pub text: &'a [u8],
    pub script: Script,
    pub world: &'a World<'a>,
    pub lists: &'a Lists,
}

impl<'a> Reading<'a> {
    pub fn new(text: &'a [u8], world: &'a World<'a>, lists: &'a Lists) -> Self {
        Reading {
            text,
            script: world.read(text),
            world,
            lists,
        }
    }
}
