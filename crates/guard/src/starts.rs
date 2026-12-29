//! Finds the longest of many values that begins at each place of a text.
//!
//! This is the search of Aho and Corasick, read from the end of the text to its
//! start. The crate `aho-corasick` can only tell all the values at a place. If
//! they contain each other, their number grows with the text, and the time with
//! the product of both. Here each place gives one value.

use std::iter;
use std::ops::Range;

use memchr::memchr;

use crate::secrets::Error;

/// The tree of all values, each read backwards, as a list of its nodes by their
/// distance from the root. So the children of a node stand side by side, and
/// one of them is found without a jump through the memory for each.
pub(crate) struct Starts {
    /// The byte that leads to each node.
    bytes: Vec<u8>,
    nodes: Vec<Node>,
}

#[derive(Default)]
struct Node {
    first_child: u32,
    children: u32,
    /// The longest other node whose bytes were also read last.
    back: u32,
    /// The longest value whose bytes were all read last.
    value: Option<u32>,
}

impl Starts {
    /// The number of a value is its place in `values`, which holds none twice.
    pub(crate) fn new(values: &[&[u8]]) -> Result<Self, Error> {
        let mut backwards: Vec<(Vec<u8>, u32)> = Vec::with_capacity(values.len());
        for (number, value) in values.iter().enumerate() {
            let number = u32::try_from(number).map_err(Error::new)?;
            backwards.push((value.iter().rev().copied().collect(), number));
        }
        backwards.sort_unstable();

        let mut starts = Starts {
            bytes: vec![0],
            nodes: vec![Node::default()],
        };
        // For each node of one distance, the values that end with its bytes.
        let mut ends: Vec<Range<usize>> = iter::once(0..values.len()).collect();
        let mut distance = 0;
        let mut node = 0;
        while !ends.is_empty() {
            let mut next_ends = Vec::with_capacity(ends.len());
            for mut same in ends {
                let shortest = backwards.get(same.start);
                let whole = shortest.filter(|(value, _)| value.len() == distance);
                same.start += usize::from(whole.is_some());
                let back = starts.nodes[node].back;
                let shorter = starts.nodes[back as usize].value;
                starts.nodes[node].value = whole.map(|(_, number)| *number).or(shorter);
                starts.add_children(node, back, &mut next_ends, same, |at| {
                    backwards[at].0[distance]
                })?;
                node += 1;
            }
            ends = next_ends;
            distance += 1;
        }
        Ok(starts)
    }

    /// Adds a child for each different byte in `same`, which is sorted by it.
    fn add_children(
        &mut self,
        parent: usize,
        back: u32,
        ends: &mut Vec<Range<usize>>,
        mut same: Range<usize>,
        byte_of: impl Fn(usize) -> u8,
    ) -> Result<(), Error> {
        let first = u32::try_from(self.nodes.len()).map_err(Error::new)?;
        self.nodes[parent].first_child = first;
        while !same.is_empty() {
            let byte = byte_of(same.start);
            let count = same.clone().take_while(|at| byte_of(*at) == byte).count();
            ends.push(same.start..same.start + count);
            same.start += count;
            // The root has no other node. All nodes nearer to it than the child
            // are there with their children.
            let back = if parent == 0 {
                0
            } else {
                self.next(back, byte)
            };
            self.bytes.push(byte);
            self.nodes.push(Node {
                back,
                ..Node::default()
            });
            self.nodes[parent].children += 1;
        }
        Ok(())
    }

    /// The places where a value begins, from the last to the first, each with the
    /// number of the longest one.
    pub(crate) fn longest<'a>(
        &'a self,
        text: &'a [u8],
    ) -> impl Iterator<Item = (usize, usize)> + 'a {
        let mut at = 0;
        text.iter()
            .enumerate()
            .rev()
            .filter_map(move |(place, byte)| {
                at = self.next(at, *byte);
                let value = self.nodes[at as usize].value?;
                Some((place, value as usize))
            })
    }

    /// The node after one more byte.
    fn next(&self, mut at: u32, byte: u8) -> u32 {
        loop {
            let node = &self.nodes[at as usize];
            let first = node.first_child as usize;
            let children = &self.bytes[first..first + node.children as usize];
            match memchr(byte, children) {
                #[allow(clippy::cast_possible_truncation, reason = "a node has 256 children")]
                Some(child) => return node.first_child + child as u32,
                None if at == 0 => return 0,
                None => at = node.back,
            }
        }
    }
}
