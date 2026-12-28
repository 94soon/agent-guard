//! Reads what code of another language gives to a call, `["bash", "-c", cmd]`,
//! and puts the texts in it that its variables and the callers of its functions
//! give.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

use cmdfacts::text::{holds, is_name_byte, is_one_of};
use regex::bytes::Regex;

use super::{line, quoted_len, unescaped};
use crate::rules::code_text::Language;

use Language::{Js, Lua, Perl, Php, Python, Ruby};

/// What stands for a value that is not known. As a program it is one of the
/// code's own.
pub const UNKNOWN: &[u8] = b"_";

/// How many values one expression may have. With more, each is still there
/// once, but not beside each other one.
const MOST_VALUES: usize = 64;
/// How many texts that are added to a variable are kept together.
const MOST_SUMS: usize = 16;
/// How far a function of the code that calls another is followed.
const DEEPEST: usize = 6;

/// An expression, as far as it says which text comes out.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Text(Vec<u8>),
    Name(Vec<u8>),
    List(Vec<Value>),
    /// The values of `{"a": "b"}`, which is no text itself.
    Dict(Vec<Value>),
    /// `a["b"]`, where a is such a thing.
    Item(Box<Value>),
    /// `a + b` and `f"{a} b"`.
    Join(Vec<Value>),
    /// `a or b`
    Any(Vec<Value>),
    /// `a.split()`
    Split(Box<Value>),
    /// `" ".join(a)`
    Line(Box<Value>),
    /// What a loop takes out of a list, or out of the lists in it.
    Each(Box<Value>, bool),
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Arg {
    pub key: Option<Vec<u8>>,
    pub value: Value,
}

/// A value once the names in it are known.
#[derive(Clone, Debug, PartialEq)]
pub enum Flat {
    Text(Vec<u8>),
    List(Vec<Vec<u8>>),
}

impl Flat {
    fn words(self) -> Vec<Vec<u8>> {
        match self {
            Flat::Text(text) => vec![text],
            Flat::List(words) => words,
        }
    }
}

/// What the names mean in one call of a function.
pub type Env = HashMap<Vec<u8>, Vec<Flat>>;

pub struct Function {
    name: Vec<u8>,
    params: Vec<Param>,
    /// Where its text starts and ends.
    start: usize,
    end: usize,
}

struct Param {
    name: Vec<u8>,
    /// Which argument it is.
    place: usize,
    takes_rest: bool,
    /// `({ cmd, host })`: one of the values of the argument.
    is_field: bool,
    default: Option<Value>,
}

/// A call that starts a program, or one of a function of the code.
pub struct Call {
    pub at: usize,
    pub args: Vec<Arg>,
    /// The function of the code, or the name that starts a program.
    pub to: To,
}

pub enum To {
    Own(Vec<u8>),
    Program {
        name: Vec<u8>,
        /// Whether the call asks for a shell.
        has_shell: bool,
    },
}

impl Value {
    pub fn names(&self) -> Vec<&[u8]> {
        match self {
            Value::Name(name) => vec![name],
            Value::List(all) | Value::Dict(all) | Value::Join(all) | Value::Any(all) => {
                all.iter().flat_map(Value::names).collect()
            }
            Value::Item(one) | Value::Split(one) | Value::Line(one) | Value::Each(one, _) => {
                one.names()
            }
            Value::Text(_) | Value::Unknown => Vec::new(),
        }
    }
}

/// The code, with what its names mean.
pub struct Code<'a> {
    text: &'a [u8],
    language: Language,
    functions: Vec<Function>,
    by_name: HashMap<Vec<u8>, Vec<usize>>,
    assigned: RefCell<HashMap<Vec<u8>, Rc<Vec<Value>>>>,
    loops: OnceCell<Vec<(Vec<u8>, Value)>>,
    /// How many bytes may still be read or made.
    left: Cell<usize>,
}

impl<'a> Code<'a> {
    pub fn new(text: &'a [u8], language: Language, left: usize) -> Self {
        let functions = functions(text, language);
        let mut by_name: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (at, function) in functions.iter().enumerate() {
            by_name.entry(function.name.clone()).or_default().push(at);
        }
        Code {
            text,
            language,
            functions,
            by_name,
            assigned: RefCell::default(),
            loops: OnceCell::new(),
            left: Cell::new(left),
        }
    }

    /// Takes these bytes from what may still be read.
    pub fn takes(&self, len: usize) -> Option<()> {
        self.left.set(self.left.get().checked_sub(len)?);
        Some(())
    }

    pub fn defines(&self, name: &[u8]) -> bool {
        self.by_name.contains_key(name)
    }

    pub fn args(&self, at: usize, is_open: bool) -> Vec<Arg> {
        let mut reader = Reader::new(&self.text[at..], self.language);
        reader.args(is_open)
    }

    /// The calls of the functions that may start something, where a program is
    /// started at these places.
    pub fn own_calls(&self, started: &[usize]) -> Option<Vec<Call>> {
        if self.functions.is_empty() || started.is_empty() {
            return Some(Vec::new());
        }
        let calls = calls(self.text, self.language, true, |name| self.defines(name));
        let mut found = self.handed_on();
        // The functions that start something, also by another one.
        let mut places = started.to_vec();
        let mut may_start = vec![false; self.functions.len()];
        for _ in 0..DEEPEST {
            places.sort_unstable();
            let mut grew = false;
            for (at, function) in self.functions.iter().enumerate() {
                let from = places.partition_point(|place| *place < function.start);
                if !may_start[at] && places.get(from).is_some_and(|at| *at < function.end) {
                    may_start[at] = true;
                    grew = true;
                }
            }
            if !grew {
                break;
            }
            let starts = |name: &[u8]| self.by_name[name].iter().any(|at| may_start[*at]);
            let own = calls.iter().filter(|(name, ..)| starts(name));
            places.extend(own.map(|(_, at, _)| *at));
            places.extend(found.iter().map(|call| call.at));
        }
        for (name, at, is_open) in calls {
            if !self.by_name[name].iter().any(|at| may_start[*at]) {
                continue;
            }
            let mut reader = Reader::new(&self.text[at..], self.language);
            let args = reader.args(is_open);
            self.takes(reader.at)?;
            found.push(Call {
                at,
                args,
                to: To::Own(name.to_vec()),
            });
        }
        Some(found)
    }

    // The functions that are handed on, with what they get there: `map(run, x)`,
    // `submit(run, "x")`, `x.forEach(run)`.
    fn handed_on(&self) -> Vec<Call> {
        static HANDS: LazyLock<Regex> = LazyLock::new(|| {
            let hands = r"\b(?P<how>i?map\w*|starmap\w*|forEach|flatMap|submit|to_thread|apply_async|run_in_executor|Thread|Process)\(\s*(?:None\s*,\s*|target\s*=\s*)?(?P<name>\w+)\s*(?P<end>[,)])";
            Regex::new(hands).expect("the pattern can be read")
        });
        let mut found = Vec::new();
        for hand in HANDS.captures_iter(self.text) {
            let get = |name| hand.name(name).map_or(&b""[..], |m| m.as_bytes());
            let (how, name) = (get("how"), get("name"));
            if !self.defines(name) {
                continue;
            }
            let (from, at) = hand.get(0).map_or((0, 0), |all| (all.start(), all.end()));
            let each = |value: Value| Value::Each(Box::new(value), how.starts_with(b"starmap"));
            let values: Vec<Value> = if get("end") == b")" {
                let list = self.value_before(from);
                list.into_iter().map(each).collect()
            } else {
                let args = self.args(at, true).into_iter();
                let args = args.map(|arg| match (&arg.key, arg.value) {
                    (Some(key), Value::List(all)) if key == b"args" => all,
                    (_, value) => vec![value],
                });
                match how {
                    _ if holds(how, b"map") => args.flatten().map(each).collect(),
                    _ => args.flatten().collect(),
                }
            };
            // Each list in the list of `starmap` holds all arguments.
            let times = if how.starts_with(b"starmap") { 4 } else { 1 };
            let values = vec![values; times].concat().into_iter();
            found.push(Call {
                at,
                args: values.map(|value| Arg { key: None, value }).collect(),
                to: To::Own(name.to_vec()),
            });
        }
        found
    }

    // What stands before `.forEach`: a name, or a list in its brackets.
    fn value_before(&self, dot: usize) -> Option<Value> {
        let before = self.text[..dot].strip_suffix(b".")?;
        let before = before.strip_suffix(b"&").unwrap_or(before).trim_ascii_end();
        let mut start = before.len();
        if matches!(before.last(), Some(b']' | b')')) {
            let mut depth = 0;
            for byte in before.iter().rev().take(4096) {
                start -= 1;
                match byte {
                    b']' | b')' => depth += 1,
                    b'[' | b'(' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
            }
        }
        let is_name = |b: &&u8| is_name_byte(**b) || **b == b'.' || **b == b'%';
        start -= before[..start].iter().rev().take_while(is_name).count();
        self.takes(before.len() - start)?;
        Some(Reader::new(&before[start..], self.language).expression(true))
    }

    // `x.forEach((a) =>` and `x.each { |a|`: each name with its values.
    fn blocks(&self) -> Vec<(Vec<u8>, Value)> {
        static BLOCKS: LazyLock<Regex> = LazyLock::new(|| {
            let blocks = r"\b(?:forEach|map|flatMap|filter|each\w*)\s*(?:\(\s*(?:async\s*)?\(?(?P<a>[\w, \[\]:]*)\)?\s*=>|(?:\{|do)\s*\|(?P<b>[\w, ()]*)\|)";
            Regex::new(blocks).expect("the pattern can be read")
        });
        let mut found = Vec::new();
        for block in BLOCKS.captures_iter(self.text) {
            let Some(value) = self.value_before(block.get(0).map_or(0, |all| all.start())) else {
                continue;
            };
            let names = block.name("a").or(block.name("b"));
            found.extend(taken(
                names.map_or(&b""[..], |names| names.as_bytes()),
                &value,
            ));
        }
        found
    }

    /// The commands that this call starts, each with whether a shell reads it.
    /// `calls` are all calls with a name in them, in the order of the code.
    pub fn commands(&self, call: &Call, calls: &[&Call]) -> Option<Vec<(Vec<u8>, bool)>> {
        let mut found = Vec::new();
        self.follow(call, calls, &Env::new(), 0, &mut found)?;
        Some(found)
    }

    fn follow(
        &self,
        call: &Call,
        calls: &[&Call],
        env: &Env,
        depth: usize,
        found: &mut Vec<(Vec<u8>, bool)>,
    ) -> Option<()> {
        let to = match &call.to {
            To::Program { name, has_shell } => {
                let made = self.lines(name, &call.args, *has_shell, env);
                self.takes(made.iter().map(|(text, _)| text.len() + 16).sum())?;
                found.extend(made);
                return Some(());
            }
            To::Own(to) => to,
        };
        if depth == DEEPEST {
            return Some(());
        }
        for at in self.by_name.get(to).into_iter().flatten() {
            let function = &self.functions[*at];
            let inner = self.bind(function, &call.args, env);
            let from = calls.partition_point(|call| call.at < function.start);
            let to = calls.partition_point(|call| call.at < function.end);
            for call in &calls[from..to] {
                self.takes(16)?;
                // Any other call is followed for itself.
                let is_given = |name: &[u8]| inner.contains_key(name) || self.uses(name, &inner);
                let mut names = call.args.iter().flat_map(|arg| arg.value.names());
                if names.any(is_given) {
                    self.follow(call, calls, &inner, depth + 1, found)?;
                }
            }
        }
        Some(())
    }

    // Whether a variable is made of what the function gets: `c = ["sh"] + args`.
    fn uses(&self, name: &[u8], env: &Env) -> bool {
        let mut seen: Vec<Vec<u8>> = vec![name.to_vec()];
        let mut at = 0;
        while at < seen.len().min(MOST_VALUES) {
            for value in self.assigned(&seen[at]).iter() {
                let names = value.names();
                if self.takes(names.len()).is_none() {
                    self.left.set(0);
                    return false;
                }
                for name in names {
                    if env.contains_key(name) {
                        return true;
                    }
                    if !seen.iter().any(|one| one == name) {
                        seen.push(name.to_vec());
                    }
                }
            }
            at += 1;
        }
        false
    }

    // What each parameter is in this call.
    fn bind(&self, function: &Function, args: &[Arg], env: &Env) -> Env {
        let mut inner = Env::new();
        let places: Vec<&Value> = args
            .iter()
            .filter(|arg| arg.key.is_none())
            .map(|arg| &arg.value)
            .collect();
        for param in &function.params {
            let mut by_key = args
                .iter()
                .filter(|arg| arg.key.as_ref() == Some(&param.name));
            let given = by_key.next().map(|arg| &arg.value);
            let given = given.or(places.get(param.place).copied());
            let value = match given {
                _ if param.takes_rest => {
                    let rest = places.iter().skip(param.place);
                    Value::List(rest.map(|value| (*value).clone()).collect())
                }
                Some(value) if param.is_field => {
                    let default = param.default.clone().into_iter();
                    let item = Value::Item(Box::new(value.clone()));
                    Value::Any([item].into_iter().chain(default).collect())
                }
                given => given
                    .or(param.default.as_ref())
                    .cloned()
                    .unwrap_or(Value::Unknown),
            };
            inner.insert(param.name.clone(), self.flat(&value, env, &mut Vec::new()));
        }
        inner
    }

    // The command lines of a call that starts a program.
    fn lines(&self, name: &[u8], args: &[Arg], has_shell: bool, env: &Env) -> Vec<(Vec<u8>, bool)> {
        let starts = |all: &[&[u8]]| all.iter().any(|one| name.starts_with(one));
        // `os.spawnlp(MODE, "make", "make", "x")`
        let has_mode = self.language == Python && starts(&[b"spawn"]);
        let is_exec = has_mode || starts(&[b"execl", b"execv", b"posix_spawn"]);
        // What stands behind the command is no word of it in the others.
        let takes_words = name.is_empty()
            || match self.language {
                Python => is_exec || name == b"create_subprocess_exec",
                Js => starts(&[b"spawn", b"execFile"]),
                Php | Lua => false,
                _ => true,
            };
        let is_command = |arg: &&Arg| match (&arg.key, &arg.value) {
            (Some(key), _) => is_one_of(key, "args cmd command"),
            (None, value) => !matches!(value, Value::Dict(_)),
        };
        let values: Vec<&Value> = args
            .iter()
            .filter(is_command)
            .map(|arg| &arg.value)
            .skip(usize::from(has_mode))
            .take(if takes_words { usize::MAX } else { 1 })
            .collect();
        let Some((first, rest)) = values.split_first() else {
            return Vec::new();
        };
        let flat = |value: &Value| self.flat(value, env, &mut Vec::new());
        let mut found = Vec::new();
        for first in flat(first) {
            let first = match first {
                Flat::List(words) => {
                    found.push((line(&words), has_shell));
                    continue;
                }
                Flat::Text(text) => text,
            };
            // `x(cmd, (error, out) => ...)`
            if name.is_empty() && matches!(rest.first(), Some(Value::Any(_))) {
                found.push((first.clone(), true));
            }
            let second = rest.first().map(|value| flat(value)).unwrap_or_default();
            let is_list = |one: &Flat| matches!(one, Flat::List(_));
            if second.iter().any(is_list) {
                for words in second.into_iter().filter(is_list) {
                    let words = words.words();
                    // `execv` names the program twice.
                    let from = usize::from(is_exec && !words.is_empty());
                    let words = [vec![first.clone()], words[from..].to_vec()].concat();
                    found.push((line(&words), has_shell));
                }
                continue;
            }
            let is_known = |value: &&Value| flat(value) != [Flat::Text(UNKNOWN.to_vec())];
            if rest.iter().any(is_known) {
                let rest: Vec<Value> = rest.iter().map(|value| (*value).clone()).collect();
                for words in flat(&Value::List(rest)) {
                    let words = words.words();
                    let from = usize::from(is_exec);
                    let words = [vec![first.clone()], words[from.min(words.len())..].to_vec()];
                    found.push((line(&words.concat()), has_shell));
                }
                continue;
            }
            // `spawn(cmd)` takes the name of a program, the others a line.
            let is_program = name.starts_with(b"spawn") || name.starts_with(b"execFile");
            found.push((first, has_shell || !is_program));
        }
        found
    }

    // Every value of an expression. `busy` are the names that are looked up.
    fn flat(&self, value: &Value, env: &Env, busy: &mut Vec<Vec<u8>>) -> Vec<Flat> {
        if self.takes(2).is_none() {
            self.left.set(0);
            return vec![Flat::Text(UNKNOWN.to_vec())];
        }
        let mut found = match value {
            Value::Text(text) => vec![Flat::Text(text.clone())],
            Value::Unknown | Value::Dict(_) => Vec::new(),
            Value::Item(one) => {
                let known = match &**one {
                    Value::Name(name) => self.assigned(name),
                    one => Rc::new(vec![one.clone()]),
                };
                let mut found = Vec::new();
                if busy.len() < DEEPEST {
                    busy.push(Vec::new());
                    for one in known.iter() {
                        if let Value::Dict(all) = one {
                            found.extend(all.iter().flat_map(|one| self.flat(one, env, busy)));
                        }
                    }
                    busy.pop();
                }
                found
            }
            Value::Name(name) => {
                let mut found = env.get(name).cloned().unwrap_or_default();
                if !busy.contains(name) && busy.len() < DEEPEST {
                    busy.push(name.clone());
                    for value in self.assigned(name).iter() {
                        found.extend(self.flat(value, env, busy));
                    }
                    busy.pop();
                } else if found.is_empty() && busy.len() < DEEPEST {
                    // `c = c + ["x"]`
                    busy.push(name.clone());
                    for value in self.assigned(name).iter() {
                        let names = value.names();
                        if self.takes(names.len()).is_none() {
                            self.left.set(0);
                            break;
                        }
                        if !names.contains(&&name[..]) {
                            found.extend(self.flat(value, env, busy));
                        }
                    }
                    busy.pop();
                }
                found
            }
            Value::Any(all) => {
                let all = all.iter().map(|one| self.flat(one, env, busy));
                all.flatten().collect()
            }
            Value::List(all) => {
                let mut lists: Vec<Flat> = vec![Flat::List(Vec::new())];
                for one in all {
                    lists = beside(lists, &self.flat(one, env, busy));
                }
                lists
            }
            Value::Join(all) => {
                let mut texts: Vec<Flat> = vec![Flat::Text(Vec::new())];
                for one in all {
                    texts = beside(texts, &self.flat(one, env, busy));
                }
                texts
            }
            Value::Split(one) => {
                let split = |one: Flat| match one {
                    Flat::Text(text) => Flat::List(words(&text)),
                    list @ Flat::List(_) => list,
                };
                self.flat(one, env, busy).into_iter().map(split).collect()
            }
            Value::Line(one) => {
                let join = |one: Flat| Flat::Text(one.words().join(&b' '));
                self.flat(one, env, busy).into_iter().map(join).collect()
            }
            Value::Each(one, is_deep) => {
                let mut found = Vec::new();
                if busy.len() < DEEPEST {
                    busy.push(Vec::new());
                    for one in self.elements(one, *is_deep, 0) {
                        found.extend(self.flat(&one, env, busy));
                    }
                    busy.pop();
                }
                found
            }
        };
        found.dedup();
        if found.len() > MOST_VALUES * MOST_VALUES {
            found.truncate(MOST_VALUES * MOST_VALUES);
        }
        if found.is_empty() {
            found.push(Flat::Text(UNKNOWN.to_vec()));
        }
        found
    }

    fn elements(&self, value: &Value, is_deep: bool, depth: usize) -> Vec<Value> {
        match value {
            Value::List(all) | Value::Dict(all) if is_deep => {
                let inner = all.iter().flat_map(|one| match one {
                    Value::List(inner) => inner.clone(),
                    one => vec![one.clone()],
                });
                inner.collect()
            }
            Value::List(all) | Value::Dict(all) => all.clone(),
            Value::Any(all) | Value::Join(all) => {
                let all = all.iter().map(|one| self.elements(one, is_deep, depth));
                all.flatten().collect()
            }
            Value::Name(name) if depth < DEEPEST => {
                let values = self.assigned(name);
                let all = values
                    .iter()
                    .map(|one| self.elements(one, is_deep, depth + 1));
                all.flatten().collect()
            }
            Value::Split(one) => match &**one {
                Value::Text(text) => words(text).into_iter().map(Value::Text).collect(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    // What the code gives to a variable, wherever it does.
    fn assigned(&self, name: &[u8]) -> Rc<Vec<Value>> {
        if let Some(known) = self.assigned.borrow().get(name) {
            return known.clone();
        }
        let mut found: Vec<Value> = Vec::new();
        let mut sums = 0;
        // To look for a name takes far less time than to read an expression.
        let mut may_read = self.takes(self.text.len() / 64).is_some();
        for at in memchr::memmem::find_iter(self.text, name) {
            let end = at + name.len();
            let is_part = at > 0 && is_name_byte(self.text[at - 1])
                || self.text.get(end).is_some_and(|b| is_name_byte(*b));
            if is_part || !may_read {
                continue;
            }
            let after = &self.text[end..];
            // `x.append("a")` adds words, and `x.extend(["a"])` a list of them.
            let adds = [&b".append("[..], b".push(", b".extend("];
            let added = adds.iter().find(|call| after.starts_with(call));
            let (value, adds, len) = if let Some(call) = added {
                let mut reader = Reader::new(&after[call.len()..], self.language);
                let mut words: Vec<Value> =
                    reader.args(true).into_iter().map(|arg| arg.value).collect();
                let value = match words.pop() {
                    Some(list) if *call == b".extend(" => list,
                    last => Value::List(words.into_iter().chain(last).collect()),
                };
                (value, true, reader.at)
            } else if let Some((len, adds)) = assigns(after) {
                let mut reader = Reader::new(&after[len..], self.language);
                (reader.expression(false), adds, reader.at)
            } else {
                continue;
            };
            may_read = self.takes(len).is_some();
            sums = if adds { sums + 1 } else { 0 };
            found.push(match found.last() {
                Some(last) if adds && sums < MOST_SUMS => Value::Join(vec![last.clone(), value]),
                _ => value,
            });
        }
        let loops = self.loops.get_or_init(|| {
            let loops = loops(self.text, self.language);
            loops.into_iter().chain(self.blocks()).collect()
        });
        let of_name = loops.iter().filter(|(one, _)| one == name);
        for (_, value) in of_name {
            // Most code loops over a few lists, and a name again and again.
            if found.len() > 256 || !found.contains(value) {
                found.push(value.clone());
            }
        }
        let found = Rc::new(found);
        let mut assigned = self.assigned.borrow_mut();
        assigned.insert(name.to_vec(), found.clone());
        found
    }
}

// Each of the first with each of the second behind it.
fn beside(first: Vec<Flat>, second: &[Flat]) -> Vec<Flat> {
    let add = |one: &Flat, two: &Flat| match (one, two) {
        (Flat::Text(one), Flat::Text(two)) => Flat::Text([&one[..], two].concat()),
        // A text beside a list is one more word.
        (Flat::Text(one), Flat::List(two)) if one.is_empty() => Flat::List(two.clone()),
        (one, two) => Flat::List([one.clone().words(), two.clone().words()].concat()),
    };
    if first.len() * second.len() <= MOST_VALUES {
        let pairs = first
            .iter()
            .flat_map(|one| second.iter().map(move |two| (one, two)));
        return pairs.map(|(one, two)| add(one, two)).collect();
    }
    let most = first.len().max(second.len());
    let pairs = first.iter().cycle().zip(second.iter().cycle()).take(most);
    pairs.map(|(one, two)| add(one, two)).collect()
}

// How long the `=` behind a variable is, with a type before it, and whether it
// adds to what is there.
fn assigns(after: &[u8]) -> Option<(usize, bool)> {
    static ASSIGNS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[ \t]*(?::[ \t]*[\w.\[\], |<>]{1,60}?)?[ \t]*(?P<add>\+|\|\||\?\?|:)?=(?P<no>[=>~])?")
            .expect("the pattern can be read")
    });
    let after = &after[..after.len().min(90)];
    let found = ASSIGNS.captures(after)?;
    let is_other = found.name("no").is_some();
    let adds = found.name("add").is_some_and(|m| m.as_bytes() == b"+");
    found
        .get(0)
        .filter(|_| !is_other)
        .map(|all| (all.end(), adds))
}

// `for a, b in LIST` and `for (const a of LIST)`: each name with its values.
fn loops(code: &[u8], language: Language) -> Vec<(Vec<u8>, Value)> {
    static LOOPS: LazyLock<Regex> = LazyLock::new(|| {
        let loops = r"\b(?:for|foreach)[ \t]*\(?[ \t]*(?:const|let|var|my)?[ \t]*[\[(]?(?P<names>[$\w][\w, \t$]*?)[\])]?[ \t]+(?:in|of)[ \t]+";
        Regex::new(loops).expect("the pattern can be read")
    });
    let mut found = Vec::new();
    for one in LOOPS.captures_iter(code) {
        let end = one.get(0).map_or(0, |all| all.end());
        let mut reader = Reader::new(&code[end..], language);
        let value = reader.expression(false);
        let names = one.name("names").map_or(&b""[..], |names| names.as_bytes());
        found.extend(taken(names, &value));
    }
    found
}

// Each of the names that a loop gives, with its values.
fn taken(names: &[u8], list: &Value) -> Vec<(Vec<u8>, Value)> {
    let names = names.split(|b| !is_name_byte(*b));
    let names: Vec<&[u8]> = names.filter(|name| !name.is_empty()).collect();
    let is_deep = names.len() > 1;
    let value = || Value::Each(Box::new(list.clone()), is_deep);
    names
        .into_iter()
        .map(|name| (name.to_vec(), value()))
        .collect()
}

// The functions of the code, in its order.
fn functions(code: &[u8], language: Language) -> Vec<Function> {
    static DEFINES: LazyLock<Regex> = LazyLock::new(|| {
        let patterns = [
            r"\b(?:def|function|sub)\s+(?:self\.)?(?P<a>\w+)\s*\((?P<p>[^)]*)\)",
            // `def run c`, and `sub run { my ($c) = @_;`
            r"\bdef\s+(?P<b>\w+)[ \t]+(?P<q>[*&\w][^\n;()=]*)",
            r"\bsub\s+(?P<c>\w+)\s*\{\s*my\s*\(?(?P<r>[^)=;]*)\)?\s*=\s*(?:@_|shift)",
            // `run = (c) =>`, `run: async c =>`, `run = function (c) {`
            r"\b(?P<d>\w+)\s*[=:]\s*(?:async\s*)?(?:function\s*\w*\s*)?\((?P<s>[^()]*)\)\s*(?::[^=\n(){]*)?(?:=>|\{)",
            r"\b(?P<e>\w+)\s*[=:]\s*(?:async\s+)?(?P<t>\w+)\s*=>",
            r"\b(?P<f>\w+)\s*=\s*lambda\b(?P<u>[^:\n]*):",
            r"\b(?P<g>\w+)\s*=\s*(?:->|lambda|proc|Proc\.new)\s*[({]?\s*\(?\|?(?P<v>[^){}|\n]*)[)|]",
            // A method: `run(c) {`
            r"(?m:^|[{;}])[ \t]*(?:(?:async|static|public|private|protected)\s+)*(?P<h>\w+)\s*\((?P<w>[^()]*)\)\s*(?::[^=\n(){]*)?\{",
        ];
        Regex::new(&patterns.join("|")).expect("the pattern can be read")
    });
    let mut found: Vec<(Function, usize)> = Vec::new();
    for define in DEFINES.captures_iter(code) {
        let get = |names: [&str; 8]| {
            let mut named = names.into_iter().filter_map(|name| define.name(name));
            named.next()
        };
        let Some(name) = get(["a", "b", "c", "d", "e", "f", "g", "h"]) else {
            continue;
        };
        if is_one_of(name.as_bytes(), "if for while switch catch function return") {
            continue;
        }
        let params = get(["p", "q", "r", "s", "t", "u", "v", "w"]);
        let params = params.map_or(&b""[..], |params| params.as_bytes());
        let line = code[..name.start()].iter().rposition(|b| *b == b'\n');
        let line = line.map_or(0, |at| at + 1);
        let indent = code[line..].iter().take_while(|b| b" \t".contains(b));
        let function = Function {
            name: name.as_bytes().to_vec(),
            params: parameters(params, language),
            start: define.get(0).map_or(0, |all| all.end()),
            end: code.len(),
        };
        found.push((function, indent.count()));
    }
    // A function ends where one starts that does not stand in it.
    let mut open: Vec<usize> = Vec::new();
    for at in 0..found.len() {
        let (start, indent) = (found[at].0.start, found[at].1);
        while let Some(last) = open.last().filter(|last| found[**last].1 >= indent) {
            found[*last].0.end = start;
            open.pop();
        }
        open.push(at);
    }
    found.into_iter().map(|(function, _)| function).collect()
}

fn parameters(text: &[u8], language: Language) -> Vec<Param> {
    let mut found = Vec::new();
    // The comma in `x: dict[str, int]` starts no parameter.
    let mut depth = 0;
    let parts = text.split(|b| {
        match b {
            b'[' | b'{' | b'<' => depth += 1,
            b']' | b'}' | b'>' => depth -= 1,
            _ => {}
        }
        *b == b',' && depth <= 0
    });
    let mut place = 0;
    for part in parts {
        let part = part.trim_ascii();
        if let Some(inner) = part.strip_prefix(b"{") {
            let end = inner.iter().position(|b| *b == b'}');
            for field in parameters(&inner[..end.unwrap_or(inner.len())], language) {
                found.push(Param {
                    place,
                    is_field: true,
                    ..field
                });
            }
            place += 1;
            continue;
        }
        let takes_rest = part.starts_with(b"...")
            || part.starts_with(b"@")
            || part.starts_with(b"*") && !part.starts_with(b"**");
        // `string $c`
        let from = part.iter().position(|b| *b == b'$').unwrap_or(0);
        let Some(start) = part[from..].iter().position(|b| is_name_byte(*b)) else {
            continue;
        };
        let name = &part[from + start..];
        let len = name.iter().take_while(|b| is_name_byte(**b)).count();
        if is_one_of(&name[..len], "self this cls") {
            continue;
        }
        let default = part.iter().position(|b| *b == b'=');
        let default = default.map(|at| Reader::new(&part[at + 1..], language).expression(false));
        found.push(Param {
            name: name[..len].to_vec(),
            place,
            takes_rest,
            is_field: false,
            default,
        });
        place += 1;
    }
    found
}

/// The places behind each `name(` that is wanted, with whether there is a
/// parenthesis. A call of another thing, `x.name(`, is one if methods count.
pub fn calls(
    code: &[u8],
    language: Language,
    has_methods: bool,
    is_wanted: impl Fn(&[u8]) -> bool,
) -> Vec<(&[u8], usize, bool)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < code.len() {
        if !is_name_byte(code[at]) {
            at += 1;
            continue;
        }
        let len = code[at..].iter().take_while(|b| is_name_byte(**b)).count();
        let (start, name) = (at, &code[at..at + len]);
        at += len;
        let blanks = code[at..].iter().take_while(|b| b" \t".contains(b)).count();
        // `run "make"`, `run.(c)` and `run.call(c)`
        let is_bare = blanks > 0 && matches!(language, Ruby | Perl);
        let open = match &code[at..] {
            [b'(', ..] => Some((1, true)),
            [b'.', b'(', ..] if language == Ruby => Some((2, true)),
            rest if rest[blanks..].starts_with(b"(") && language != Ruby => {
                Some((blanks + 1, true))
            }
            rest if is_bare && matches!(rest.get(blanks), Some(b'"' | b'\'' | b'[' | b'%')) => {
                Some((blanks, false))
            }
            rest if language == Ruby && rest.starts_with(b".call(") => Some((6, true)),
            _ => None,
        };
        let Some((skip, is_open)) = open else {
            continue;
        };
        if !is_wanted(name) {
            continue;
        }
        let before = code[..start].trim_ascii_end();
        let is_member = [&b"."[..], b"->", b"::"]
            .iter()
            .find_map(|mark| code[..start].strip_suffix(*mark))
            .is_some_and(|before| {
                const MODULES: &str = "subprocess sp os child_process cp childProcess asyncio \
                    Open3 IO Kernel Process re";
                let start = before.iter().rposition(|b| !is_name_byte(*b));
                let base = &before[start.map_or(0, |at| at + 1)..];
                if has_methods {
                    return is_one_of(base, MODULES);
                }
                let own = [&b"self"[..], b"this", b"cls", b"$self", b"$this"];
                !own.iter().any(|one| before.ends_with(one)) && !before.ends_with(b")")
            });
        let is_definition = [&b"def"[..], b"function", b"sub"]
            .iter()
            .any(|word| before.ends_with(word));
        if !is_member && !is_definition {
            found.push((name, at + skip, is_open));
        }
    }
    found
}

// The words of a line, without its quotes.
fn words(text: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let mut quote = None;
    for byte in text {
        match (byte, quote) {
            (b'\'' | b'"', None) => {
                quote = Some(*byte);
                word.get_or_insert_default();
            }
            (byte, Some(open)) if *byte == open => quote = None,
            (byte, None) if byte.is_ascii_whitespace() => found.extend(word.take()),
            (byte, _) => word.get_or_insert_default().push(*byte),
        }
    }
    found.extend(word);
    found
}

struct Reader<'a> {
    code: &'a [u8],
    at: usize,
    language: Language,
    depth: usize,
}

impl<'a> Reader<'a> {
    fn new(code: &'a [u8], language: Language) -> Self {
        Reader {
            code,
            at: 0,
            language,
            depth: 0,
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.code.get(self.at..).unwrap_or_default()
    }

    // Blanks, and in brackets the ends of lines and comments too.
    fn blank(&mut self, is_inner: bool) {
        while let Some(byte) = self.rest().first() {
            let is_comment = match byte {
                b'#' => matches!(self.language, Python | Ruby | Perl | Php),
                b'/' => self.language == Js && self.rest().starts_with(b"//"),
                _ => false,
            };
            match byte {
                b' ' | b'\t' | b'\r' => self.at += 1,
                b'\n' if is_inner => self.at += 1,
                b'\\' if self.rest().starts_with(b"\\\n") => self.at += 2,
                _ if is_inner && is_comment => {
                    let line = self.rest().iter().position(|b| *b == b'\n');
                    self.at += line.unwrap_or(self.rest().len());
                }
                _ => break,
            }
        }
    }

    // What stands up to the bracket that closes, which is read too.
    fn args(&mut self, is_open: bool) -> Vec<Arg> {
        let mut found = Vec::new();
        self.depth += 1;
        loop {
            self.blank(is_open);
            let rest = self.rest();
            match rest.first() {
                None => break,
                Some(b')' | b']' | b'}') => {
                    self.at += 1;
                    break;
                }
                Some(b'\n' | b';') if !is_open => break,
                Some(b',' | b';') => {
                    self.at += 1;
                    continue;
                }
                _ => {}
            }
            // `args=[...]`, `chdir: x`
            let len = rest.iter().take_while(|b| is_name_byte(**b)).count();
            let behind = rest[len..].trim_ascii_start();
            let is_key = len > 0
                && match behind {
                    [b'=', next, ..] => !b"=>~".contains(next),
                    [b':', next, ..] => *next != b':',
                    _ => false,
                };
            let key = is_key.then(|| rest[..len].to_vec());
            if is_key {
                self.at += rest.len() - behind.len() + 1;
            }
            let start = self.at;
            let value = self.expression(is_open);
            found.push(Arg { key, value });
            if self.at == start {
                self.at += 1;
            }
        }
        self.depth -= 1;
        found
    }

    /// The expression that starts here. Outside of brackets a line ends it.
    fn expression(&mut self, is_inner: bool) -> Value {
        // Nobody writes this many brackets, and each takes a part of the stack.
        if self.depth > 60 {
            self.at = self.code.len();
            return Value::Unknown;
        }
        let mut any: Vec<Value> = Vec::new();
        let mut sum: Vec<Value> = Vec::new();
        loop {
            self.blank(is_inner);
            let rest = self.rest();
            let Some(byte) = rest.first() else { break };
            match byte {
                b',' | b')' | b']' | b'}' | b';' | b'\n' => break,
                // `for a in b: x()`
                b':' if !is_inner && self.language == Python => break,
                b'"' | b'\'' | b'`' => {
                    let value = self.quoted(false);
                    let value = self.behind(value);
                    sum.push(value);
                }
                b'[' => {
                    self.at += 1;
                    let all = self.args(true).into_iter().map(|arg| arg.value).collect();
                    let value = self.behind(Value::List(all));
                    sum.push(value);
                }
                // The values of `{"a": "b"}`.
                b'{' => {
                    self.at += 1;
                    let all = self.args(true).into_iter().map(|arg| match arg.value {
                        Value::Any(mut all) if all.len() == 2 => {
                            all.pop().unwrap_or(Value::Unknown)
                        }
                        value => value,
                    });
                    let value = Value::Dict(all.collect());
                    let value = self.behind(value);
                    sum.push(value);
                }
                b'(' => {
                    self.at += 1;
                    let mut all: Vec<Value> =
                        self.args(true).into_iter().map(|arg| arg.value).collect();
                    let is_tuple = all.len() != 1 || self.code[..self.at].ends_with(b",)");
                    let value = match is_tuple {
                        true => Value::List(all),
                        false => all.remove(0),
                    };
                    let value = self.behind(value);
                    sum.push(value);
                }
                b'%' if self.language == Ruby
                    && rest.len() > 2
                    && !rest[1].is_ascii_whitespace() =>
                {
                    let from = if matches!(rest[1], b'w' | b'W' | b'i') {
                        2
                    } else {
                        1
                    };
                    let value = self.words(from);
                    sum.push(value);
                }
                // `"a %s" % x`
                b'%' if matches!(sum.last(), Some(Value::Text(_))) => {
                    self.at += 1;
                    let value = self.expression(is_inner);
                    let text = sum.pop();
                    if let Some(Value::Text(text)) = text {
                        let given = match value {
                            Value::List(all) => all,
                            value => vec![value],
                        };
                        sum.push(filled(&text, b"%s", &given));
                    }
                }
                b'/' => {
                    self.at += 1;
                    sum.push(Value::Text(b"/".to_vec()));
                }
                b'|' | b'&' | b'?' | b':' | b'<' | b'>' | b'=' | b'!' => {
                    self.at += 1;
                    any.extend(joined(std::mem::take(&mut sum)));
                }
                _ if is_name_byte(*byte) => {
                    let len = rest.iter().take_while(|b| is_name_byte(**b)).count();
                    let word = &rest[..len];
                    if len < 3 && matches!(rest.get(len), Some(b'"' | b'\'')) {
                        self.at += len;
                        let value = self.quoted(word.contains(&b'f') || word.contains(&b'F'));
                        let value = self.behind(value);
                        sum.push(value);
                    } else if word == b"qw" && self.language == Perl {
                        let value = self.words(2);
                        sum.push(value);
                    } else if is_one_of(word, "if or and else for while unless in of") {
                        self.at += len;
                        any.extend(joined(std::mem::take(&mut sum)));
                    } else if is_one_of(word, "await new not async yield return") {
                        self.at += len;
                    } else {
                        self.at += len;
                        let value = match self.rest() {
                            // `String.raw` is read as a member below.
                            [b'(', ..] => {
                                self.at += 1;
                                let args = self.args(true);
                                called(None, word, args)
                            }
                            _ => Value::Name(word.to_vec()),
                        };
                        let value = self.behind(value);
                        sum.push(value);
                    }
                }
                _ => self.at += 1,
            }
        }
        any.extend(joined(sum));
        match any.len() {
            0 => Value::Unknown,
            1 => any.remove(0),
            _ => Value::Any(any),
        }
    }

    // The members and calls behind a value: `x.y`, `x.split()`, `x[1:]`.
    fn behind(&mut self, value: Value) -> Value {
        let mut value = value;
        loop {
            let rest = self.rest();
            let marks: &[&[u8]] = match self.language {
                Perl | Php => &[b"->", b"::"],
                Lua => &[b":"],
                _ => &[b"?.", b"!.", b"&.", b"::", b"."],
            };
            let mark = marks.iter().find(|mark| rest.starts_with(mark));
            let mark = mark.map(|mark| mark.len());
            if rest.starts_with(b"[") {
                self.at += 1;
                self.args(true);
                let item = Value::Item(Box::new(value.clone()));
                value = Value::Any(vec![value, item]);
                continue;
            }
            let Some(mark) = mark else { return value };
            let name = &rest[mark..];
            let len = name.iter().take_while(|b| is_name_byte(**b)).count();
            if len == 0 {
                return value;
            }
            let name = &name[..len];
            self.at += mark + len;
            if self.rest().starts_with(b"(") {
                self.at += 1;
                let args = self.args(true);
                value = called(Some(value), name, args);
            } else {
                value = match value {
                    Value::Name(_) if name == b"split" => Value::Split(Box::new(value)),
                    // `CMDS.a`, and `self.cmd`
                    Value::Name(_) => Value::Any(vec![
                        Value::Name(name.to_vec()),
                        Value::Item(Box::new(value)),
                    ]),
                    value => value,
                };
            }
        }
    }

    // `%w[a b]` and `qw(a b)`
    fn words(&mut self, from: usize) -> Value {
        let rest = &self.rest()[from.min(self.rest().len())..];
        let close = match rest.first() {
            Some(b'[') => b']',
            Some(b'(') => b')',
            Some(b'{') => b'}',
            Some(b'<') => b'>',
            Some(same) => *same,
            None => b' ',
        };
        let inner = rest.get(1..).unwrap_or_default();
        let len = inner.iter().position(|b| *b == close);
        let len = len.unwrap_or(inner.len());
        self.at += from + 1 + len + 1;
        let words = inner[..len].split(u8::is_ascii_whitespace);
        let words = words.filter(|word| !word.is_empty());
        Value::List(words.map(|word| Value::Text(word.to_vec())).collect())
    }

    // The text that starts here, with the names that are filled in.
    fn quoted(&mut self, is_filled: bool) -> Value {
        let rest = self.rest();
        let (inner, len) = quoted_len(rest);
        let quote = rest[0];
        self.at += len;
        let mark: &[u8] = match self.language {
            Python if is_filled => b"{",
            Js if quote == b'`' => b"${",
            Ruby if quote != b'\'' => b"#{",
            Perl | Php if quote != b'\'' => b"$",
            _ => return Value::Text(unescaped(&rest[inner])),
        };
        holes(&rest[inner], mark, self.language, self.depth)
    }
}

/// The texts and the expressions of a text that has some in it.
pub fn holes(text: &[u8], mark: &[u8], language: Language, depth: usize) -> Value {
    let mut parts = Vec::new();
    let mut from = 0;
    let mut at = 0;
    while at < text.len() {
        if text[at] == b'\\' {
            at += 2;
            continue;
        }
        if !text[at..].starts_with(mark) {
            at += 1;
            continue;
        }
        if mark == b"{" && text[at..].starts_with(b"{{") {
            at += 2;
            continue;
        }
        let start = at + mark.len();
        let (expression, end) = if mark == b"$" {
            // `$x`, `${x}` and `{$x->y}`
            let braces = usize::from(text[start..].starts_with(b"{"));
            let name = &text[start + braces..];
            let len = name.iter().take_while(|b| is_name_byte(**b)).count();
            (&name[..len], start + braces + len + braces)
        } else {
            let mut depth = 0;
            let len = text[start..].iter().position(|b| {
                depth += i32::from(*b == b'{');
                depth -= i32::from(*b == b'}');
                depth < 0
            });
            let len = len.unwrap_or(text.len() - start);
            let mut inner = &text[start..start + len];
            if mark == b"{" {
                // `{x!r}` and `{x:>5}`
                let form = inner.iter().position(|b| b"!:".contains(b));
                inner = &inner[..form.unwrap_or(inner.len())];
            }
            (inner, start + len + 1)
        };
        if expression.is_empty() {
            at += 1;
            continue;
        }
        parts.push(Value::Text(unescaped(&text[from..at])));
        let mut reader = Reader::new(expression, language);
        reader.depth = depth + 1;
        parts.push(reader.expression(true));
        at = end.min(text.len());
        from = at;
    }
    parts.push(Value::Text(unescaped(&text[from.min(text.len())..])));
    match parts.len() {
        1 => parts.remove(0),
        _ => Value::Join(parts),
    }
}

fn joined(mut sum: Vec<Value>) -> Option<Value> {
    match sum.len() {
        0 => None,
        1 => sum.pop(),
        _ => Some(Value::Join(sum)),
    }
}

// The text with what is given in place of each mark.
fn filled(text: &[u8], mark: &[u8], given: &[Value]) -> Value {
    let mut parts = Vec::new();
    let mut from = 0;
    let mut given = given.iter();
    for at in memchr::memmem::find_iter(text, mark) {
        parts.push(Value::Text(text[from..at].to_vec()));
        parts.push(given.next().cloned().unwrap_or(Value::Unknown));
        // `{}`, `{0}` and `{name}`
        let len = match mark {
            b"{" => text[at..].iter().position(|b| *b == b'}'),
            _ => None,
        };
        from = len.map_or(at + mark.len(), |len| at + len + 1);
    }
    parts.push(Value::Text(text[from..].to_vec()));
    Value::Join(parts)
}

// What a call gives back, as far as it only changes the form of a text.
fn called(base: Option<Value>, name: &[u8], args: Vec<Arg>) -> Value {
    let mut args = args.into_iter().map(|arg| arg.value);
    let is_module = |base: &Option<Value>, modules: &str| matches!(base, Some(Value::Name(name)) if is_one_of(name, modules));
    match (name, base) {
        (b"split" | b"shellsplit" | b"shellwords", base) => {
            let of_module = is_module(&base, "shlex Shellwords re");
            let one = match base {
                Some(base) if !of_module => base,
                _ => args.next().unwrap_or(Value::Unknown),
            };
            Value::Split(Box::new(one))
        }
        (b"join", base) if is_module(&base, "path os File posixpath Path") => {
            let mut parts = Vec::new();
            for arg in args {
                if !parts.is_empty() {
                    parts.push(Value::Text(b"/".to_vec()));
                }
                parts.push(arg);
            }
            Value::Join(parts)
        }
        // `" ".join(x)`, `shlex.join(x)` and `x.join(" ")`
        (b"join", Some(Value::Text(_))) => {
            Value::Line(Box::new(args.next().unwrap_or(Value::Unknown)))
        }
        (b"join", base) => {
            let one = match base {
                Some(base) if !is_module(&Some(base.clone()), "shlex Shellwords") => base,
                _ => args.next().unwrap_or(Value::Unknown),
            };
            Value::Line(Box::new(one))
        }
        (b"format", Some(Value::Text(text))) if holds(&text, b"{") => {
            filled(&text, b"{", &args.collect::<Vec<_>>())
        }
        (b"concat", Some(base)) => Value::Join([base].into_iter().chain(args).collect()),
        // `os.environ.get("X", "x")`
        (b"get" | b"getenv", _) => args.nth(1).unwrap_or(Value::Unknown),
        (b"quote" | b"escape" | b"shellescape" | b"from", Some(base)) => {
            args.next().unwrap_or(base)
        }
        // `Object.entries(x)`
        (_, base) if is_module(&base, "Object Array") => args.next().unwrap_or(Value::Unknown),
        (_, Some(base)) => base,
        (_, None) => {
            let one = args.next().unwrap_or(Value::Unknown);
            match args.next() {
                Some(_) => Value::Unknown,
                None => one,
            }
        }
    }
}
