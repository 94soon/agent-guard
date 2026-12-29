//! Reads what code of another language gives to a call, `["bash", "-c", cmd]`,
//! and puts the texts in it that its variables and the callers of its functions
//! give.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
/// How far a variable that is made of another is followed.
const DEEPEST: usize = 6;
/// How far a function of the code that calls another is followed.
const MOST_FUNCTIONS: usize = 32;
/// How many expressions in each other are read, as each takes a part of the
/// stack.
const MOST_INNER: usize = 60;
/// How much of a call is read once all that may be read is used up.
const A_FEW: usize = 256;
/// The least that all calls together may still use then, and each of them.
const SHARED: usize = 1 << 22;
const LEAST: usize = 2048;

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
    /// What a loop takes out of a list.
    Each(Rc<Value>, Place),
    Unknown,
}

/// Which part of each value a loop gives to a name.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Place {
    Whole,
    /// `for a, b in x`: the place of the name, and how many names there are.
    Of(usize, usize),
    /// The argument that `starmap` makes of it.
    Arg(usize),
}

#[derive(Clone, Debug)]
pub struct Arg {
    pub key: Option<Vec<u8>>,
    pub value: Value,
}

/// A value once the names in it are known.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Flat {
    Text(Vec<u8>),
    List(Vec<Vec<u8>>),
}

impl Flat {
    // What it takes to copy it.
    fn len(&self) -> usize {
        match self {
            Flat::Text(text) => 1 + text.len() / 16,
            Flat::List(words) => 1 + words.iter().map(|word| 1 + word.len() / 16).sum::<usize>(),
        }
    }

    // Puts the other behind it.
    fn add(&mut self, other: &Flat) {
        if let (Flat::Text(text), Flat::Text(more)) = (&mut *self, other) {
            text.extend(more);
            return;
        }
        // A text beside a list is one more word.
        let mut words = match std::mem::replace(self, Flat::List(Vec::new())) {
            Flat::Text(text) if text.is_empty() => Vec::new(),
            own => own.words(),
        };
        match other {
            Flat::Text(text) => words.push(text.clone()),
            Flat::List(more) => words.extend(more.iter().cloned()),
        }
        *self = Flat::List(words);
    }

    fn words(self) -> Vec<Vec<u8>> {
        match self {
            Flat::Text(text) => vec![text],
            Flat::List(words) => words,
        }
    }
}

/// What the names mean in one call of a function.
pub type Env = BTreeMap<Vec<u8>, Vec<Flat>>;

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
            Value::Item(one) | Value::Split(one) | Value::Line(one) => one.names(),
            Value::Each(one, _) => one.names(),
            Value::Text(_) | Value::Unknown => Vec::new(),
        }
    }

    // How many values are in it.
    fn size(&self) -> usize {
        1 + match self {
            Value::List(all) | Value::Dict(all) | Value::Join(all) | Value::Any(all) => {
                all.iter().map(Value::size).sum()
            }
            Value::Item(one) | Value::Split(one) | Value::Line(one) => one.size(),
            Value::Each(one, _) => one.size(),
            Value::Name(_) | Value::Text(_) | Value::Unknown => 0,
        }
    }
}

/// What the code gives to a variable in one place.
struct Given {
    value: Value,
    has_names: bool,
    /// Whether it names the variable itself.
    on_itself: bool,
    /// Where it stands. What a loop gives stands behind all others.
    at: usize,
    /// How much code it is.
    len: usize,
}

/// All that the code gives to a variable.
#[derive(Default)]
struct Assigned {
    /// In the order of the code.
    all: Vec<Given>,
    /// `x = {"a": "b"}`: no value of `x`, but of `x["a"]`.
    dicts: Vec<Given>,
}

// The entry of an `Env` for what a loop takes out of this parameter.
fn each_of(name: &[u8]) -> Vec<u8> {
    [name, b"[]"].concat()
}

// A name, its value, and how much code that is.
type Loop = (Vec<u8>, Value, usize);
type Loops = HashMap<Vec<u8>, Vec<(Value, usize)>>;

/// The code, with what its names mean. Whatever goes from a name to its values,
/// or from a function to the calls in it, takes from `left`, and from the
/// `share` of the call once nothing is left.
pub struct Code<'a> {
    text: &'a [u8],
    language: Language,
    functions: Vec<Function>,
    by_name: HashMap<Vec<u8>, Vec<usize>>,
    /// Where each name may get a value.
    places: OnceCell<HashMap<&'a [u8], Vec<usize>>>,
    assigned: RefCell<HashMap<Vec<u8>, Rc<Assigned>>>,
    loops: OnceCell<Loops>,
    /// The functions that were followed, each with what it got.
    seen: RefCell<HashSet<(usize, Env)>>,
    /// How many bytes may still be read or made.
    left: Cell<usize>,
    /// How many of them each call may use when all others are used up. So no
    /// call takes away what a later one needs.
    each_share: Cell<usize>,
    share: Cell<usize>,
    /// How many bytes of what is given to names may still be read, which is done
    /// once for each name.
    given_left: Cell<usize>,
    /// Where the call is that is followed.
    call_at: Cell<usize>,
    /// Whether something was not followed to its end.
    is_cut: Cell<bool>,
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
            places: OnceCell::new(),
            assigned: RefCell::default(),
            loops: OnceCell::new(),
            seen: RefCell::default(),
            left: Cell::new(left),
            each_share: Cell::new(left.max(SHARED)),
            share: Cell::new(0),
            given_left: Cell::new(left),
            call_at: Cell::new(0),
            is_cut: Cell::new(false),
        }
    }

    /// Takes these bytes from what may still be read, and says whether there is
    /// more.
    pub fn takes(&self, len: usize) -> bool {
        let left = if self.is_spent() {
            &self.share
        } else {
            &self.left
        };
        left.set(left.get().saturating_sub(len));
        if self.is_spent() {
            self.is_cut.set(true);
        }
        !self.is_out()
    }

    // Whether each call has only its share.
    fn is_spent(&self) -> bool {
        self.left.get() == 0
    }

    // Whether this call has used that too.
    fn is_out(&self) -> bool {
        self.is_spent() && self.share.get() == 0
    }

    pub fn is_cut(&self) -> bool {
        self.is_cut.get()
    }

    /// The code from here on, or a little of it if too much was read before.
    pub fn from(&self, at: usize) -> &'a [u8] {
        let rest = &self.text[at..];
        match self.is_spent() {
            true => &rest[..rest.len().min(A_FEW)],
            false => rest,
        }
    }

    // The same for what is given to a name.
    fn given_from(&self, at: usize) -> &'a [u8] {
        let rest = &self.text[at..];
        match self.given_left.get() {
            0 => &rest[..rest.len().min(A_FEW)],
            _ => rest,
        }
    }

    fn takes_given(&self, len: usize) {
        let left = self.given_left.get().saturating_sub(len);
        self.given_left.set(left);
        if left == 0 {
            self.is_cut.set(true);
        }
    }

    pub fn defines(&self, name: &[u8]) -> bool {
        self.by_name.contains_key(name)
    }

    pub fn args(&self, at: usize, is_open: bool) -> Vec<Arg> {
        let mut reader = Reader::new(self.from(at), self.language);
        let args = reader.args(is_open);
        self.takes(reader.at);
        args
    }

    /// The calls of the functions that may start something, where a program is
    /// started at these places.
    pub fn own_calls(&self, started: &[usize]) -> Vec<Call> {
        if self.functions.is_empty() || started.is_empty() {
            return Vec::new();
        }
        let calls = calls(self.text, self.language, true, |name| self.defines(name));
        let mut found = self.handed_on();
        // The functions that start something, also by another one.
        let mut places = started.to_vec();
        let mut may_start = vec![false; self.functions.len()];
        let mut starting: HashSet<&[u8]> = HashSet::new();
        let mut grew = true;
        for _ in 0..MOST_FUNCTIONS {
            places.sort_unstable();
            places.dedup();
            grew = false;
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
            let functions = self.functions.iter().zip(&may_start);
            starting = functions
                .filter(|(_, may_start)| **may_start)
                .map(|(function, _)| &function.name[..])
                .collect();
            let own = calls.iter().filter(|(name, ..)| starting.contains(name));
            places.extend(own.map(|(_, at, _)| *at));
            places.extend(found.iter().map(|call| call.at));
        }
        if grew {
            self.is_cut.set(true);
        }
        for (name, at, is_open) in calls {
            // With more functions than these, any may start something.
            if grew || starting.contains(name) {
                found.push(Call {
                    at,
                    args: self.args(at, is_open),
                    to: To::Own(name.to_vec()),
                });
            }
        }
        found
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
            let each = |value: Value| Value::Each(Rc::new(value), Place::Whole);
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
                    // Each list in the list of `starmap` holds all arguments.
                    _ if how.starts_with(b"starmap") => {
                        let list = Rc::new(args.flatten().next().unwrap_or(Value::Unknown));
                        let arg = |at| Value::Each(list.clone(), Place::Arg(at));
                        (0..4).map(arg).collect()
                    }
                    _ if holds(how, b"map") => args.flatten().map(each).collect(),
                    _ => args.flatten().collect(),
                }
            };
            let values = values.into_iter();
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
        let len = before.len() - start;
        if self.given_left.get() == 0 && len > A_FEW {
            return None;
        }
        self.takes_given(len);
        Some(Reader::new(&before[start..], self.language).expression(true))
    }

    // `x.forEach((a) =>` and `x.each { |a|`: each name with its values.
    fn blocks(&self) -> Vec<Loop> {
        static BLOCKS: LazyLock<Regex> = LazyLock::new(|| {
            let blocks = r"\b(?:forEach|map|flatMap|filter|each\w*)\s*(?:\(\s*(?:async\s*)?\(?(?P<a>[\w, \[\]:]*)\)?\s*=>|(?:\{|do)\s*\|(?P<b>[\w, ()]*)\|)";
            Regex::new(blocks).expect("the pattern can be read")
        });
        let mut found = Vec::new();
        for block in BLOCKS.captures_iter(self.text) {
            let left = self.given_left.get();
            let Some(value) = self.value_before(block.get(0).map_or(0, |all| all.start())) else {
                continue;
            };
            let names = block.name("a").or(block.name("b"));
            let names = names.map_or(&b""[..], |names| names.as_bytes());
            found.extend(taken(names, value, left - self.given_left.get()));
        }
        found
    }

    /// Gives each of so many calls the same share.
    pub fn share(&self, calls: usize) {
        let each = self.each_share.get() / calls.max(1);
        self.each_share.set(each.max(LEAST));
    }

    /// The commands that this call starts, each with whether a shell reads it.
    /// `calls` are all calls with a name in them, in the order of the code.
    pub fn commands(&self, call: &Call, calls: &[&Call]) -> Vec<(Vec<u8>, bool)> {
        let mut found = Vec::new();
        self.call_at.set(call.at);
        // The calls in a function are followed for themselves too, so what is
        // given to it needs less.
        let share = match call.to {
            To::Own(_) => (self.each_share.get() / 16).max(LEAST),
            To::Program { .. } => self.each_share.get(),
        };
        loop {
            let was_spent = self.is_spent();
            self.share.set(share);
            self.follow(call, calls, &Env::new(), &mut Vec::new(), &mut found);
            // The call that uses up the rest is followed once more, as the others
            // behind it are.
            if was_spent || !self.is_spent() {
                return found;
            }
        }
    }

    /// What this call would start if its function were a shell.
    pub fn as_command(&self, call: &Call) -> Vec<(Vec<u8>, bool)> {
        self.call_at.set(call.at);
        self.share.set(self.each_share.get());
        self.lines(b"", &call.args, true, &Env::new())
    }

    // `inside` are the functions that lead to this call.
    fn follow(
        &self,
        call: &Call,
        calls: &[&Call],
        env: &Env,
        inside: &mut Vec<usize>,
        found: &mut Vec<(Vec<u8>, bool)>,
    ) {
        let to = match &call.to {
            To::Program { name, has_shell } => {
                found.extend(self.lines(name, &call.args, *has_shell, env));
                return;
            }
            To::Own(to) => to,
        };
        if inside.len() == MOST_FUNCTIONS {
            self.is_cut.set(true);
            return;
        }
        for at in self.by_name.get(to).into_iter().flatten() {
            // A call in the function that it calls is followed for itself.
            if !self.takes(1) || inside.contains(at) {
                continue;
            }
            let function = &self.functions[*at];
            let inner = self.bind(function, &call.args, env);
            let is_new = self.seen.borrow_mut().insert((*at, inner.clone()));
            if !is_new {
                continue;
            }
            inside.push(*at);
            let from = calls.partition_point(|call| call.at < function.start);
            let to = calls.partition_point(|call| call.at < function.end);
            for call in &calls[from..to] {
                if !self.takes(1) {
                    break;
                }
                self.follow(call, calls, &inner, inside, found);
            }
            inside.pop();
            // It was not followed to its end, so another call may do that.
            if self.is_out() {
                self.seen.borrow_mut().remove(&(*at, inner));
            }
        }
    }

    // What each parameter is in this call.
    fn bind(&self, function: &Function, args: &[Arg], env: &Env) -> Env {
        let mut inner = Env::new();
        self.takes(function.params.len() * args.len());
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
            // What a loop in the function takes out of it.
            let each = Value::Each(Rc::new(value), Place::Whole);
            let each = self.flat(&each, env, &mut Vec::new());
            if each != [Flat::Text(UNKNOWN.to_vec())] {
                inner.insert(each_of(&param.name), each);
            }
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
        let is_list = |one: &Flat| matches!(one, Flat::List(_));
        let first = flat(first);
        // What stands behind the first: a list, or all the others.
        let mut behind = rest.first().map(|value| flat(value)).unwrap_or_default();
        behind.retain(is_list);
        let is_known = |value: &&Value| flat(value) != [Flat::Text(UNKNOWN.to_vec())];
        if (behind.is_empty() || first.iter().any(is_list)) && rest.iter().any(is_known) {
            let rest = rest.iter().map(|value| (*value).clone());
            behind = flat(&Value::List(rest.collect()));
        }
        // `execv` names the program twice.
        let from = usize::from(is_exec);
        let behind = behind.into_iter().map(Flat::words);
        let behind: Vec<_> = behind
            .map(|words| words.into_iter().skip(from).collect::<Vec<_>>())
            .collect();
        // `spawn(cmd)` takes the name of a program, the others a line.
        let is_program = name.starts_with(b"spawn") || name.starts_with(b"execFile");
        let mut found = Vec::new();
        for first in first {
            let mut made = Vec::new();
            match first {
                // `system(*a, *b)`, and `popen(a, "r")`
                Flat::List(first) => {
                    for words in &behind {
                        made.push((line(&[&first[..], words].concat()), has_shell));
                    }
                    made.push((line(&first), has_shell));
                }
                Flat::Text(first) => {
                    // `x(cmd, (error, out) => ...)`
                    if name.is_empty() && matches!(rest.first(), Some(Value::Any(_))) {
                        made.push((first.clone(), true));
                    }
                    for words in &behind {
                        let words = [std::slice::from_ref(&first), words].concat();
                        made.push((line(&words), has_shell));
                    }
                    if behind.is_empty() {
                        made.push((first, has_shell || !is_program));
                    }
                }
            }
            self.takes(made.iter().map(|(text, _)| text.len() + 16).sum());
            found.extend(made);
            if self.is_out() {
                break;
            }
        }
        found
    }

    // Every value of an expression. `busy` are the names that are looked up.
    fn flat(&self, value: &Value, env: &Env, busy: &mut Vec<Vec<u8>>) -> Vec<Flat> {
        let mut found = match value {
            Value::Text(text) => vec![Flat::Text(text.clone())],
            Value::Unknown | Value::Dict(_) => Vec::new(),
            Value::Name(_) | Value::Item(_) | Value::Each(..) if self.is_out() => Vec::new(),
            Value::Item(one) => {
                let (known, name) = match &**one {
                    Value::Name(name) => (self.assigned(name), each_of(name)),
                    _ => Default::default(),
                };
                let known = known.dicts.iter().map(|given| &given.value);
                let known = known.chain([&**one]);
                let mut found = Vec::new();
                // `d = {"a": d["b"]}` is not followed again.
                if busy.len() < DEEPEST && (name.is_empty() || !busy.contains(&name)) {
                    busy.push(name);
                    for one in known {
                        if let Value::Dict(all) = one {
                            self.takes(1);
                            found.extend(all.iter().flat_map(|one| self.flat(one, env, busy)));
                        }
                    }
                    busy.pop();
                }
                found
            }
            Value::Name(name) => {
                let mut found = env.get(name).cloned().unwrap_or_default();
                let is_busy = busy.contains(name);
                let is_known = is_busy && !found.is_empty();
                let values = match is_known {
                    true => Rc::default(),
                    false => self.assigned(name),
                };
                busy.push(name.clone());
                for given in self.within(self.in_order(&values)) {
                    self.takes(1);
                    // `c = c + ["x"]` is not followed again.
                    let is_known = is_busy && given.on_itself;
                    let is_last = busy.len() > DEEPEST && given.has_names;
                    if !is_known && !is_last && !self.is_long(given) {
                        found.extend(self.flat(&given.value, env, busy));
                    }
                }
                busy.pop();
                found
            }
            Value::Any(all) => {
                let all = all.iter().map(|one| self.flat(one, env, busy));
                all.flatten().collect()
            }
            Value::List(all) => {
                let mut lists: Vec<Flat> = vec![Flat::List(Vec::new())];
                for one in all {
                    self.beside(&mut lists, &self.flat(one, env, busy));
                }
                lists
            }
            Value::Join(all) => {
                let mut texts: Vec<Flat> = vec![Flat::Text(Vec::new())];
                for one in all {
                    self.beside(&mut texts, &self.flat(one, env, busy));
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
            Value::Each(one, place) => {
                let mut found = Vec::new();
                if busy.len() < DEEPEST {
                    busy.push(Vec::new());
                    let (elements, names) = self.elements(one, *place);
                    for one in self.within(elements) {
                        found.extend(self.flat(&one, env, busy));
                    }
                    if *place == Place::Whole {
                        let given = names.iter().filter_map(|name| env.get(&each_of(name)));
                        found.extend(given.flatten().cloned());
                    }
                    busy.pop();
                }
                found
            }
        };
        self.takes(1 + found.iter().map(Flat::len).sum::<usize>());
        found.dedup();
        if found.len() > MOST_VALUES * MOST_VALUES {
            found.truncate(MOST_VALUES * MOST_VALUES);
            self.is_cut.set(true);
        }
        if found.is_empty() {
            found.push(Flat::Text(UNKNOWN.to_vec()));
        }
        found
    }

    // Puts each of the second behind each of the first.
    fn beside(&self, first: &mut Vec<Flat>, second: &[Flat]) {
        let len = first.len();
        let all = len * second.len();
        let is_each = all <= MOST_VALUES;
        let wanted = if is_each { all } else { len.max(second.len()) };
        if wanted > len {
            // Each value is copied, and it may be a long list.
            let copied = first.iter().map(Flat::len).sum::<usize>() * wanted / len;
            self.takes(copied);
            if self.is_out() {
                return;
            }
            *first = match is_each {
                true => first
                    .iter()
                    .flat_map(|one| vec![one.clone(); second.len()])
                    .collect(),
                false => first.iter().cycle().take(wanted).cloned().collect(),
            };
        }
        // What stands in the call itself is always read.
        let added = second.iter().map(Flat::len).max().unwrap_or(0);
        self.takes(wanted * added);
        if self.is_out() && wanted > 1 {
            return;
        }
        for (one, two) in first.iter_mut().zip(second.iter().cycle()) {
            one.add(two);
        }
    }

    // What a name got: first what names the name itself. A call with only its
    // share starts with what stands right before it.
    fn in_order<'b>(&self, values: &'b Assigned) -> Box<dyn Iterator<Item = &'b Given> + 'b> {
        let all = &values.all;
        if self.is_spent() {
            let near = all.partition_point(|given| given.at < self.call_at.get());
            let (before, behind) = all.split_at(near);
            return Box::new(before.iter().rev().chain(behind));
        }
        let on_itself = all.iter().filter(|given| given.on_itself);
        let others = all.iter().filter(|given| !given.on_itself);
        Box::new(on_itself.chain(others))
    }

    // Those of them that a call may follow. With only its share it keeps half of
    // that for the rest of its arguments.
    fn within<T>(&self, all: impl IntoIterator<Item = T>) -> impl Iterator<Item = T> {
        let keep = self.share.get() / 2;
        let all = all.into_iter();
        all.take_while(move |_| !self.is_spent() || self.share.get() > keep)
    }

    // Whether it takes more than a good part of the share.
    fn is_long(&self, given: &Given) -> bool {
        self.is_spent() && given.len > self.share.get() / 4
    }

    // What a loop over this gives to a name, and the names that lead to it.
    // Each name is looked up once: `a = a + b` and `b = b + a` have an end.
    fn elements(&self, value: &Value, place: Place) -> (Vec<Value>, BTreeSet<Vec<u8>>) {
        let mut found = Vec::new();
        let mut names = BTreeSet::new();
        let mut todo = vec![value.clone()];
        while let Some(value) = todo.pop() {
            self.takes(1);
            if self.is_out() {
                break;
            }
            let is_dict = matches!(value, Value::Dict(_));
            match value {
                Value::List(all) | Value::Dict(all) => {
                    self.takes(all.len());
                    found.extend(all.into_iter().flat_map(|one| match (one, place) {
                        // `for name, value in {}.items()`
                        (one, Place::Whole | Place::Of(_, 2)) if is_dict => vec![one],
                        (Value::List(inner), Place::Of(at, names)) if inner.len() == names => {
                            inner.into_iter().skip(at).take(1).collect()
                        }
                        (Value::List(inner), Place::Of(..)) => inner,
                        (Value::List(inner), Place::Arg(at)) => {
                            inner.into_iter().skip(at).take(1).collect()
                        }
                        (one, _) => vec![one],
                    }));
                }
                Value::Any(all) | Value::Join(all) => todo.extend(all.into_iter().rev()),
                Value::Name(name) if !names.contains(&name) => {
                    let known = self.assigned(&name);
                    let mut all = Vec::new();
                    let given = self.in_order(&known).chain(&known.dicts);
                    for given in self.within(given) {
                        self.takes(1);
                        if !self.is_long(given) {
                            self.takes(given.len / 8);
                            all.push(given.value.clone());
                        }
                    }
                    todo.extend(all.into_iter().rev());
                    names.insert(name);
                }
                Value::Split(one) => {
                    if let Value::Text(text) = *one {
                        found.extend(words(&text).into_iter().map(Value::Text));
                    }
                }
                _ => {}
            }
        }
        // A share is enough for the first of them.
        if self.is_spent() {
            found.truncate(1 + self.share.get() / 128);
        }
        (found, names)
    }

    // What the code gives to a variable, wherever it does.
    fn assigned(&self, name: &[u8]) -> Rc<Assigned> {
        if let Some(known) = self.assigned.borrow().get(name) {
            return known.clone();
        }
        let given = |value: Value, at, len| Given {
            has_names: !value.names().is_empty(),
            on_itself: value.names().contains(&name),
            value,
            at,
            len,
        };
        let mut found: Vec<Given> = Vec::new();
        let mut sums = 0;
        let places = self.places.get_or_init(|| given_places(self.text));
        for at in places.get(name).into_iter().flatten() {
            let after = self.given_from(*at);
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
            self.takes_given(len);
            sums = if adds { sums + 1 } else { 0 };
            let (value, len) = match found.last() {
                Some(last) if adds && sums < MOST_SUMS => {
                    (Value::Join(vec![last.value.clone(), value]), last.len + len)
                }
                _ => (value, len),
            };
            found.push(given(value, *at, len));
        }
        let loops = self.loops.get_or_init(|| {
            let mut loops = Loops::new();
            for (name, value, len) in self.for_loops().into_iter().chain(self.blocks()) {
                let known = loops.entry(name).or_default();
                // Most code loops over a few lists, and a name again and again.
                if known.len() > 256 || !known.iter().any(|(known, _)| *known == value) {
                    known.push((value, len));
                }
            }
            loops
        });
        let of_name = loops.get(name).into_iter().flatten();
        let in_loops = of_name.map(|(value, len)| given(value.clone(), usize::MAX, *len));
        found.extend(in_loops);
        let (dicts, all) = found
            .into_iter()
            .partition(|given| matches!(given.value, Value::Dict(_)));
        let found = Rc::new(Assigned { all, dicts });
        let mut assigned = self.assigned.borrow_mut();
        assigned.insert(name.to_vec(), found.clone());
        found
    }

    // `for a, b in LIST` and `for (const a of LIST)`: each name with its values.
    fn for_loops(&self) -> Vec<Loop> {
        static LOOPS: LazyLock<Regex> = LazyLock::new(|| {
            let loops = r"\b(?:for|foreach)[ \t]*\(?[ \t]*(?:const|let|var|my)?[ \t]*[\[(]?(?P<names>[$\w][\w, \t$]*?)[\])]?[ \t]+(?:in|of)[ \t]+";
            Regex::new(loops).expect("the pattern can be read")
        });
        let mut found = Vec::new();
        for one in LOOPS.captures_iter(self.text) {
            let end = one.get(0).map_or(0, |all| all.end());
            let mut reader = Reader::new(self.given_from(end), self.language);
            let value = reader.expression(false);
            self.takes_given(reader.at);
            let names = one.name("names").map_or(&b""[..], |names| names.as_bytes());
            found.extend(taken(names, value, reader.at));
        }
        found
    }
}

// The end of each name that has something like `=` or `.push(` behind it.
fn given_places(code: &[u8]) -> HashMap<&[u8], Vec<usize>> {
    let mut found: HashMap<&[u8], Vec<usize>> = HashMap::new();
    let mut at = 0;
    let mut first: &[u8] = b"";
    for word in code.split(|b| !is_name_byte(*b)) {
        let end = at + word.len();
        if code[..at].ends_with(b"\n") {
            first = b"";
        }
        if first.is_empty() {
            first = word;
        }
        let next = code[end..].iter().find(|b| !b" \t".contains(b));
        let is_given = match next {
            // `if x: y = z` gives nothing to `x`.
            Some(b':') => !is_one_of(first, "if elif while for with"),
            Some(b) => b"=+|?.".contains(b),
            None => false,
        };
        if !word.is_empty() && is_given {
            found.entry(word).or_default().push(end);
        }
        at = end + 1;
    }
    found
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

// Each of the names that a loop gives, with its values.
fn taken(names: &[u8], list: Value, len: usize) -> Vec<Loop> {
    let names = names.split(|b| !is_name_byte(*b));
    let names: Vec<&[u8]> = names.filter(|name| !name.is_empty()).collect();
    let place = |at| match names.len() {
        1 => Place::Whole,
        len => Place::Of(at, len),
    };
    let list = Rc::new(list);
    let value = |at| Value::Each(list.clone(), place(at));
    let names = names.iter().enumerate();
    names
        .map(|(at, name)| (name.to_vec(), value(at), len))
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
        let line = memchr::memrchr(b'\n', &code[..name.start()]);
        let line = line.map_or(0, |at| at + 1);
        let indent = code[line..].iter().take_while(|b| b" \t".contains(b));
        let function = Function {
            name: name.as_bytes().to_vec(),
            params: parameters(params, language, false),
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

// `is_inner` is for the names in `{ cmd, host }`, which hold no such list.
fn parameters(text: &[u8], language: Language, is_inner: bool) -> Vec<Param> {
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
        if let Some(inner) = part.strip_prefix(b"{").filter(|_| !is_inner) {
            let end = inner.iter().position(|b| *b == b'}');
            for field in parameters(&inner[..end.unwrap_or(inner.len())], language, true) {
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

/// Whether the name that starts here is called with what stands at `at`, as in
/// `system cmd` and `system *%w[a b]`, and is no word of a text or a comment.
pub fn is_bare_call(code: &[u8], start: usize, at: usize, language: Language) -> bool {
    const BEFORE: &str = "do then else elsif begin ensure rescue return and or not if unless while \
        until when puts print p";
    const BEHIND: &str = "if unless while until and or end do then rescue";
    let is_blank = |b: &u8| b" \t".contains(b);
    let is_value = match (&code[at..], language) {
        ([b'$' | b'@', b, ..], Ruby | Perl) => is_name_byte(*b) || b"{@".contains(b),
        ([b'q', b'w', b, ..], Perl) => b"([{</|! ".contains(b),
        ([b'*', b, ..], Ruby) => is_name_byte(*b) || b"%@[(".contains(b),
        ([b'%', rest @ ..], Ruby) => {
            let rest = match rest {
                [b'w' | b'W' | b'i' | b'I' | b'q' | b'Q', rest @ ..] => rest,
                rest => rest,
            };
            matches!(rest, [b'[' | b'(' | b'{' | b'<' | b'|' | b'!' | b'/', ..])
        }
        (rest, Ruby) => {
            let word = |text: &[u8]| text.iter().take_while(|b| is_name_byte(**b)).count();
            let len = word(rest);
            let behind = &rest[len..];
            let blanks = behind.iter().take_while(|b| is_blank(b)).count();
            let next = &behind[blanks..];
            len > 0
                && !is_one_of(&rest[..len], BEHIND)
                && !rest[0].is_ascii_digit()
                && match next {
                    []
                    | [
                        b'\n' | b'\r' | b',' | b';' | b')' | b'}' | b'#' | b'|' | b'&',
                        ..,
                    ] => true,
                    [b'.', b, ..] | [b':', b':' | b'/', b, ..] if blanks == 0 => is_name_byte(*b),
                    [b'[', ..] => blanks == 0,
                    [b'+' | b'?', b, ..] => is_blank(b),
                    _ => is_one_of(&next[..word(next)], BEHIND),
                }
        }
        _ => false,
    };
    if !is_value {
        return false;
    }
    // Only the end of a very long line is looked at.
    let before = &code[start.saturating_sub(4 * A_FEW)..start];
    let line = memchr::memrchr(b'\n', before).map_or(before, |at| &before[at + 1..]);
    let mut last = b' ';
    let is_comment = line.iter().any(|b| {
        let is_mark = *b == b'#' && is_blank(&last);
        last = *b;
        is_mark
    });
    let modules = [
        "Open3.", "IO.", "Kernel.", "Process.", "Open3::", "Kernel::", "CORE::",
    ];
    let line = modules
        .iter()
        .find_map(|module| line.strip_suffix(module.as_bytes()))
        .unwrap_or(line)
        .trim_ascii_end();
    let word = line.iter().rev().take_while(|b| is_name_byte(**b)).count();
    let is_called = match line.last() {
        None => true,
        Some(b) if is_name_byte(*b) => is_one_of(&line[line.len() - word..], BEFORE),
        Some(b) => b";({[|&=!,?:>".contains(b),
    };
    // `=pod` to `=cut` and `=begin` to `=end`, as far as one page before
    let is_manual = || {
        let page = &code[start.saturating_sub(64 * A_FEW)..];
        let mark = memchr::memmem::rfind(&page[..page.len() - (code.len() - start)], b"\n=");
        mark.is_some_and(|at| {
            let mark = &page[at + 2..];
            mark[0].is_ascii_alphabetic() && !mark.starts_with(b"cut") && !mark.starts_with(b"end")
        })
    };
    !is_comment && is_called && !is_manual()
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
            _ if is_bare && is_bare_call(code, start, at + blanks, language) => {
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
        &self.code[self.at..]
    }

    // Code can end anywhere, also behind an open bracket.
    fn skip(&mut self, len: usize) {
        self.at = self.code.len().min(self.at + len);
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
                self.skip(1);
            }
        }
        self.depth -= 1;
        found
    }

    /// The expression that starts here. Outside of brackets a line ends it.
    fn expression(&mut self, is_inner: bool) -> Value {
        if self.depth > MOST_INNER {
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
                    if let Some((text, len)) = long_text(rest).filter(|_| self.language == Lua) {
                        self.skip(len);
                        let value = self.behind(Value::Text(text.to_vec()));
                        sum.push(value);
                        continue;
                    }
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
                b'%' if self.has_words() => {
                    let from = rest[1..].iter().take_while(|b| is_name_byte(**b)).count();
                    let value = match rest[1] {
                        b'w' | b'W' | b'i' | b'I' => self.words(1 + from),
                        b'q' => Value::Text(self.enclosed(1 + from).to_vec()),
                        _ => holes(self.enclosed(1 + from), b"#{", Ruby, self.depth),
                    };
                    let value = self.behind(value);
                    sum.push(value);
                }
                // `"a %s" % x`
                b'%' if matches!(sum.last(), Some(Value::Text(_))) => {
                    self.at += 1;
                    self.depth += 1;
                    let value = self.expression(is_inner);
                    self.depth -= 1;
                    let text = sum.pop();
                    if let Some(Value::Text(text)) = text {
                        let given = match value {
                            Value::List(all) => all,
                            value => vec![value],
                        };
                        sum.push(filled(&text, &given));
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
                    } else if is_one_of(word, "if or and else for while unless in of")
                        || matches!(self.language, Ruby | Lua)
                            && is_one_of(word, "do end rescue then until")
                    {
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

    // Whether `%w[a b]` or `%[a b]` starts here, and not `total%60` or
    // `"%s" %[a]`.
    fn has_words(&self) -> bool {
        let (kind, rest) = match self.rest() {
            [b'%', b'w' | b'W' | b'i' | b'I' | b'q' | b'Q', rest @ ..] => (true, rest),
            [_, rest @ ..] => (false, rest),
            [] => return false,
        };
        let before = &self.code[..self.at];
        let is_operator = before
            .trim_ascii_end()
            .last()
            .is_some_and(|b| is_name_byte(*b) || matches!(b, b')' | b']' | b'}' | b'"' | b'\''));
        // `run %w[a b]`
        let is_apart = kind && before.ends_with(b" ");
        self.language == Ruby
            && matches!(
                rest.first(),
                Some(b'[' | b'(' | b'{' | b'<' | b'|' | b'!' | b'/')
            )
            && (!is_operator || is_apart)
    }

    // The members and calls behind a value: `x.y`, `x.split()`, `x[1:]`.
    fn behind(&mut self, value: Value) -> Value {
        let mut value = value;
        let mut links = 0;
        loop {
            links += 1;
            if links > MOST_INNER / 4 {
                value = Value::Unknown;
            }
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
                // `{{{}[0]}[0]}[0]` would be twice as long with each index.
                value = match value {
                    Value::Dict(_) if value.size() > A_FEW => Value::Item(Box::new(value)),
                    Value::Name(_) | Value::Dict(_) => {
                        Value::Any(vec![value.clone(), Value::Item(Box::new(value))])
                    }
                    value => value,
                };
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
        let words = self.enclosed(from).split(u8::is_ascii_whitespace);
        let words = words.filter(|word| !word.is_empty());
        Value::List(words.map(|word| Value::Text(word.to_vec())).collect())
    }

    // What stands between the bracket that comes then and its other one.
    fn enclosed(&mut self, from: usize) -> &'a [u8] {
        self.skip(from);
        let rest = self.rest();
        let open = rest.first().copied().unwrap_or(b' ');
        let close = match open {
            b'[' => b']',
            b'(' => b')',
            b'{' => b'}',
            b'<' => b'>',
            same => same,
        };
        let inner = rest.get(1..).unwrap_or_default();
        let mut depth = 0;
        let len = inner.iter().position(|b| {
            depth += i32::from(*b == open && open != close);
            depth -= i32::from(*b == close);
            depth < 0
        });
        let len = len.unwrap_or(inner.len());
        self.skip(1 + len + 1);
        &inner[..len]
    }

    // The text that starts here, with the names that are filled in.
    fn quoted(&mut self, is_filled: bool) -> Value {
        let rest = self.rest();
        let (inner, len) = quoted_len(rest);
        let quote = rest[0];
        self.skip(len);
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

/// The text of Lua that starts here, `[[a b]]` or `[=[a b]=]`, and how long it is
/// with its brackets.
pub fn long_text(rest: &[u8]) -> Option<(&[u8], usize)> {
    let inner = rest.strip_prefix(b"[")?;
    let level = inner.iter().take_while(|b| **b == b'=').count();
    let text = inner[level..].strip_prefix(b"[")?;
    let close = [b"]", &inner[..level], b"]"].concat();
    let len = memchr::memmem::find(text, &close).unwrap_or(text.len());
    Some((&text[..len], rest.len().min(len + 2 * close.len())))
}

// The text with what is given in place of each `%s`.
fn filled(text: &[u8], given: &[Value]) -> Value {
    let mut parts = Vec::new();
    let mut from = 0;
    let mut given = given.iter();
    for at in memchr::memmem::find_iter(text, b"%s") {
        parts.push(Value::Text(text[from..at].to_vec()));
        parts.push(given.next().cloned().unwrap_or(Value::Unknown));
        from = at + 2;
    }
    parts.push(Value::Text(text[from..].to_vec()));
    Value::Join(parts)
}

// The same with `{}`, `{0}`, `{name[a]}` and `{:>{width}}`. `{{` is a brace.
fn formatted(text: &[u8], given: &[Value]) -> Value {
    let mut parts = Vec::new();
    let mut plain = Vec::new();
    let mut given = given.iter();
    let mut at = 0;
    while let Some(byte) = text.get(at) {
        let is_brace = matches!(byte, b'{' | b'}');
        if is_brace && text.get(at + 1) == Some(byte) {
            plain.push(*byte);
            at += 2;
        } else if *byte == b'{' {
            let mut depth = 0;
            let len = text[at..].iter().take(A_FEW).position(|b| {
                depth += i32::from(*b == b'{');
                depth -= i32::from(*b == b'}');
                depth == 0
            });
            parts.push(Value::Text(std::mem::take(&mut plain)));
            parts.push(given.next().cloned().unwrap_or(Value::Unknown));
            // What stands behind an open one is still read.
            at += len.unwrap_or(0) + 1;
        } else {
            plain.push(*byte);
            at += 1;
        }
    }
    parts.push(Value::Text(plain));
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
            formatted(&text, &args.collect::<Vec<_>>())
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
