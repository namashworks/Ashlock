//! Native Ashlock IR runtime - Phase 1 (zero-dependency interpreter).
//!
//! Reads a `.cir` text file (see ../../docs/ir-spec.md) and executes it with
//! the same observable semantics as the Python reference interpreter
//! (`src/ashlock/irvm.py`). This proves the native execution path end-to-end;
//! decrypt + integrity + scorch (reading `.cby` directly) and a Cranelift JIT
//! are the next steps.
//!
//! Usage: `ashlock-rt program.cir`

mod cby;
#[cfg(feature = "jit")]
mod jit;
mod json;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::process;
use std::rc::Rc;

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------
#[derive(Clone)]
enum Value {
    Num(f64),
    Str(String),
    Bool(bool),
    Null,
    List(Rc<RefCell<Vec<Value>>>),
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Num(n) => *n != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.borrow().is_empty(),
    }
}

fn as_num(v: &Value) -> Result<f64, String> {
    match v {
        Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        Value::Num(n) => Ok(*n),
        _ => Err("expected a number".into()),
    }
}

fn fmt_num(n: f64) -> String {
    // Match the Python reference display (vm.py `_display`): an integer-valued
    // float prints as `str(int(v))` (plain positional digits, no exponent, and
    // -0.0 as "0"); every other finite value uses Python's repr.
    if n.is_nan() {
        return "nan".to_string();
    }
    if n.is_infinite() {
        return if n > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    if n.fract() == 0.0 {
        if n == 0.0 {
            return "0".to_string(); // also folds -0.0 -> "0", as Python does
        }
        if n.abs() < 9_007_199_254_740_992.0 {
            return format!("{}", n as i64); // exact within 2^53
        }
        return format!("{:.0}", n); // large integer-valued: full positional digits
    }
    py_float_repr(n)
}

/// Render a non-integer finite f64 as Python's `repr`/`str` does: the shortest
/// round-tripping digits, positional unless the decimal point would sit more
/// than four places left of the first digit (or past the 16th), where Python
/// switches to `e` notation with a signed, at-least-two-digit exponent.
fn py_float_repr(n: f64) -> String {
    // Step 1: how many significant digits does the shortest round-tripping form
    // need? Rust's parameterless `{:e}` gives that count (it is unique). Rust's
    // own tie-break in this mode can differ from CPython's, so we use only the
    // length here, not the digits.
    let shortest = format!("{:e}", n.abs());
    let k = shortest
        .split('e')
        .next()
        .unwrap()
        .chars()
        .filter(|c| c.is_ascii_digit())
        .count()
        .max(1);

    // Step 2: re-render at exactly that many significant digits. Rust's
    // fixed-precision `{:.*e}` rounds half-to-even, matching CPython's dtoa, so
    // the digits (last one included, ties included) are now Python-identical.
    let neg = n.is_sign_negative();
    let sci = format!("{:.*e}", k - 1, n.abs()); // e.g. "1.234e-5"
    let (mant, exp_s) = sci.split_once('e').expect("scientific form has 'e'");
    let exp: i32 = exp_s.parse().expect("integer exponent");

    // Significant digits with no dot; drop trailing zeros (shortest form has
    // none) but keep at least one digit. A rounding carry such as 9.99 -> 10.0
    // already bumped `exp`, so no extra digit handling is needed here.
    let mut digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let decpt = exp + 1; // position of the decimal point within `digits`
    let sign = if neg { "-" } else { "" };

    // Step 3: positional unless Python would switch to `e` notation.
    if decpt <= -4 || decpt > 16 {
        let esign = if exp < 0 { "-" } else { "+" };
        let mant_out = if digits.len() == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        return format!("{}{}e{}{:02}", sign, mant_out, esign, exp.abs());
    }
    let d = digits.as_str();
    let positional = if decpt <= 0 {
        format!("0.{}{}", "0".repeat((-decpt) as usize), d)
    } else if (decpt as usize) < d.len() {
        format!("{}.{}", &d[..decpt as usize], &d[decpt as usize..])
    } else {
        format!("{}{}", d, "0".repeat(decpt as usize - d.len()))
    };
    format!("{}{}", sign, positional)
}

/// CPython `float.__mod__`: the remainder takes the sign of the divisor.
fn py_mod(x: f64, y: f64) -> f64 {
    let mut m = x % y; // Rust % is fmod (sign of dividend, truncated quotient)
    if m != 0.0 {
        if (y < 0.0) != (m < 0.0) {
            m += y;
        }
    } else {
        m = 0.0_f64.copysign(y);
    }
    m
}

/// CPython `float.__floordiv__`: floor of the true quotient, computed via fmod
/// so it stays consistent with `py_mod` and snaps to the nearest integer.
fn py_floordiv(x: f64, y: f64) -> f64 {
    let m = x % y;
    let mut div = (x - m) / y;
    if m != 0.0 && (y < 0.0) != (m < 0.0) {
        div -= 1.0;
    }
    if div != 0.0 {
        let fl = div.floor();
        if div - fl > 0.5 {
            fl + 1.0
        } else {
            fl
        }
    } else {
        0.0_f64.copysign(x / y)
    }
}

fn display(v: &Value, nested: bool) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(true) => "true".into(),
        Value::Bool(false) => "false".into(),
        Value::Num(n) => fmt_num(*n),
        Value::Str(s) => {
            if nested {
                format!("\"{}\"", s)
            } else {
                s.clone()
            }
        }
        Value::List(l) => {
            let parts: Vec<String> = l.borrow().iter().map(|e| display(e, true)).collect();
            format!("[{}]", parts.join(", "))
        }
    }
}

fn values_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Null, Value::Null) => true,
        // Structural list equality, matching the Python reference ([1,2]==[1,2]).
        (Value::List(x), Value::List(y)) => {
            let (x, y) = (x.borrow(), y.borrow());
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| values_eq(p, q))
        }
        // Numbers and bools compare numerically (Python: True == 1.0).
        _ => match (as_num(a), as_num(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        },
    }
}

fn cmp(a: &Value, b: &Value) -> Result<std::cmp::Ordering, String> {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Ok(x.cmp(y)),
        _ => {
            let (x, y) = (as_num(a)?, as_num(b)?);
            x.partial_cmp(&y).ok_or_else(|| "cannot compare NaN".into())
        }
    }
}

fn binop(op: &BinOp, a: &Value, b: &Value) -> Result<Value, String> {
    use std::cmp::Ordering::*;
    use BinOp::*;
    Ok(match op {
        Add => match (a, b) {
            (Value::List(x), Value::List(y)) => {
                let mut v = x.borrow().clone();
                v.extend(y.borrow().iter().cloned());
                Value::List(Rc::new(RefCell::new(v)))
            }
            (Value::Str(_), _) | (_, Value::Str(_)) => {
                Value::Str(format!("{}{}", display(a, false), display(b, false)))
            }
            _ => Value::Num(as_num(a)? + as_num(b)?),
        },
        Sub => Value::Num(as_num(a)? - as_num(b)?),
        Mul => Value::Num(as_num(a)? * as_num(b)?),
        Div => {
            let d = as_num(b)?;
            if d == 0.0 {
                return Err("division by zero".into());
            }
            Value::Num(as_num(a)? / d)
        }
        Mod => {
            let (x, y) = (as_num(a)?, as_num(b)?);
            if y == 0.0 {
                return Err("modulo by zero".into());
            }
            Value::Num(py_mod(x, y)) // CPython float.__mod__ semantics
        }
        Pow => Value::Num(as_num(a)?.powf(as_num(b)?)),
        FDiv => {
            let (x, y) = (as_num(a)?, as_num(b)?);
            if y == 0.0 {
                return Err("division by zero".into());
            }
            Value::Num(py_floordiv(x, y)) // CPython float.__floordiv__ semantics
        }
        Eq => Value::Bool(values_eq(a, b)),
        Ne => Value::Bool(!values_eq(a, b)),
        Lt => Value::Bool(cmp(a, b)? == Less),
        Le => Value::Bool(cmp(a, b)? != Greater),
        Gt => Value::Bool(cmp(a, b)? == Greater),
        Ge => Value::Bool(cmp(a, b)? != Less),
    })
}

fn index(obj: &Value, idx: &Value) -> Result<Value, String> {
    match obj {
        Value::List(l) => {
            let l = l.borrow();
            let i = resolve_index(as_num(idx)? as i64, l.len())?;
            Ok(l[i].clone())
        }
        Value::Str(s) => {
            let chars: Vec<char> = s.chars().collect();
            let i = resolve_index(as_num(idx)? as i64, chars.len())?;
            Ok(Value::Str(chars[i].to_string()))
        }
        _ => Err("cannot index this value".into()),
    }
}

fn resolve_index(mut i: i64, len: usize) -> Result<usize, String> {
    if i < 0 {
        i += len as i64;
    }
    if i < 0 || i as usize >= len {
        return Err("index out of range".into());
    }
    Ok(i as usize)
}

fn set_index(obj: &Value, idx: &Value, val: Value) -> Result<(), String> {
    match obj {
        Value::List(l) => {
            let len = l.borrow().len();
            let i = resolve_index(as_num(idx)? as i64, len)?;
            l.borrow_mut()[i] = val;
            Ok(())
        }
        _ => Err("cannot assign into this value".into()),
    }
}

/// Canonical `int()` text format, identical to the Python reference
/// (vm.py `_parse_int_text`): ASCII digits with an optional single leading sign
/// and single underscores between digits. Unicode / full-width digits, leading,
/// trailing or doubled underscores, and empty input are rejected, so every
/// backend parses the same strings the same way.
fn parse_int_text(s: &str) -> Result<i64, ()> {
    let t = s.trim();
    let b = t.as_bytes();
    let mut i = 0usize;
    let mut out = String::new();
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        if b[i] == b'-' {
            out.push('-');
        }
        i += 1;
    }
    let mut have_digit = false;
    let mut prev_digit = false;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() {
            out.push(c as char);
            have_digit = true;
            prev_digit = true;
        } else if c == b'_' {
            // An underscore is allowed only between two digits.
            if !prev_digit || i + 1 >= b.len() || !b[i + 1].is_ascii_digit() {
                return Err(());
            }
            prev_digit = false;
        } else {
            return Err(());
        }
        i += 1;
    }
    if !have_digit {
        return Err(());
    }
    out.parse::<i64>().map_err(|_| ())
}

fn call_builtin(name: &str, args: &[Value]) -> Result<Value, String> {
    match name {
        "len" => match &args[0] {
            Value::Str(s) => Ok(Value::Num(s.chars().count() as f64)),
            Value::List(l) => Ok(Value::Num(l.borrow().len() as f64)),
            _ => Err("len() unsupported".into()),
        },
        "str" => Ok(Value::Str(display(&args[0], false))),
        "int" => match &args[0] {
            Value::Str(s) => parse_int_text(s)
                .map(|n| Value::Num(n as f64))
                .map_err(|_| format!("int(): invalid literal {:?}", s)),
            v => Ok(Value::Num(as_num(v)?.trunc())),
        },
        "abs" => Ok(Value::Num(as_num(&args[0])?.abs())),
        "min" => fold_minmax(args, true),
        "max" => fold_minmax(args, false),
        "range" => build_range(args),
        _ => Err(format!("call to undefined function {:?}", name)),
    }
}

fn fold_minmax(args: &[Value], want_min: bool) -> Result<Value, String> {
    let items: Vec<Value> = if args.len() == 1 {
        if let Value::List(l) = &args[0] {
            l.borrow().clone()
        } else {
            args.to_vec()
        }
    } else {
        args.to_vec()
    };
    if items.is_empty() {
        return Err("min()/max() of empty sequence".into());
    }
    let mut best = items[0].clone();
    for v in &items[1..] {
        let take = if want_min {
            as_num(v)? < as_num(&best)?
        } else {
            as_num(v)? > as_num(&best)?
        };
        if take {
            best = v.clone();
        }
    }
    Ok(best)
}

fn build_range(args: &[Value]) -> Result<Value, String> {
    let nums: Vec<i64> = args.iter().map(|a| as_num(a).map(|n| n as i64)).collect::<Result<_, _>>()?;
    let (start, stop, step) = match nums.as_slice() {
        [n] => (0, *n, 1),
        [a, b] => (*a, *b, 1),
        [a, b, c] => {
            if *c == 0 {
                return Err("range() step must not be zero".into());
            }
            (*a, *b, *c)
        }
        _ => return Err("range() takes 1 to 3 arguments".into()),
    };
    let mut out = Vec::new();
    let mut i = start;
    while (step > 0 && i < stop) || (step < 0 && i > stop) {
        out.push(Value::Num(i as f64));
        i += step;
    }
    Ok(Value::List(Rc::new(RefCell::new(out))))
}

// ---------------------------------------------------------------------------
// IR model
// ---------------------------------------------------------------------------
#[derive(Clone)]
enum BinOp {
    Add, Sub, Mul, Div, Mod, Pow, FDiv, Eq, Ne, Lt, Le, Gt, Ge,
}

impl BinOp {
    fn parse(t: &str) -> Result<BinOp, String> {
        Ok(match t {
            "ADD" => BinOp::Add, "SUB" => BinOp::Sub, "MUL" => BinOp::Mul,
            "DIV" => BinOp::Div, "MOD" => BinOp::Mod, "POW" => BinOp::Pow,
            "FDIV" => BinOp::FDiv, "EQ" => BinOp::Eq, "NE" => BinOp::Ne,
            "LT" => BinOp::Lt, "LE" => BinOp::Le, "GT" => BinOp::Gt, "GE" => BinOp::Ge,
            _ => return Err(format!("unknown binop {:?}", t)),
        })
    }
}

enum Instr {
    Const(usize, usize),
    LoadV(usize, String),
    StoreV(String, usize),
    Binop(usize, BinOp, usize, usize),
    Not(usize, usize),
    Neg(usize, usize),
    Jump(usize),
    Jf(usize, usize),
    Call(usize, String, Vec<usize>),
    Print(Vec<usize>),
    Blist(usize, Vec<usize>),
    Index(usize, usize, usize),
    SetIdx(usize, usize, usize),
    Ret(usize),
    Halt,
}

struct Func {
    params: Vec<String>,
    // Parallel to params: num | list | any. Only the JIT reads these, so the
    // default (interpreter-only) build would warn it is unused.
    #[cfg_attr(not(feature = "jit"), allow(dead_code))]
    param_tags: Vec<String>,
    nregs: usize,
    code: Vec<Instr>,
}

struct Program {
    consts: Vec<Value>,
    funcs: HashMap<String, Rc<Func>>,
    main: Rc<Func>,
}

// ---------------------------------------------------------------------------
// Parser (.cir text form)
// ---------------------------------------------------------------------------
fn parse_const(line: &str) -> Result<Value, String> {
    let mut it = line.splitn(2, ' ');
    let tag = it.next().unwrap_or("");
    match tag {
        "N" => Ok(Value::Null),
        "B" => Ok(Value::Bool(it.next() == Some("1"))),
        "F" => it.next().unwrap_or("0").parse::<f64>().map(Value::Num).map_err(|e| e.to_string()),
        "S" => {
            let hex = it.next().unwrap_or("");
            let bytes = hex_decode(hex)?;
            Ok(Value::Str(String::from_utf8(bytes).map_err(|e| e.to_string())?))
        }
        _ => Err(format!("bad const line {:?}", line)),
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn parse_instr(line: &str) -> Result<Instr, String> {
    let t: Vec<&str> = line.split_whitespace().collect();
    let u = |s: &str| s.parse::<usize>().map_err(|e| e.to_string());
    Ok(match t[0] {
        "CONST" => Instr::Const(u(t[1])?, u(t[2])?),
        "LOADV" => Instr::LoadV(u(t[1])?, t[2].to_string()),
        "STOREV" => Instr::StoreV(t[1].to_string(), u(t[2])?),
        "BINOP" => Instr::Binop(u(t[1])?, BinOp::parse(t[2])?, u(t[3])?, u(t[4])?),
        "NOT" => Instr::Not(u(t[1])?, u(t[2])?),
        "NEG" => Instr::Neg(u(t[1])?, u(t[2])?),
        "JUMP" => Instr::Jump(u(t[1])?),
        "JF" => Instr::Jf(u(t[1])?, u(t[2])?),
        "CALL" => {
            let argc = u(t[3])?;
            let args = t[4..4 + argc].iter().map(|x| u(x)).collect::<Result<_, _>>()?;
            Instr::Call(u(t[1])?, t[2].to_string(), args)
        }
        "PRINT" => {
            let argc = u(t[1])?;
            let args = t[2..2 + argc].iter().map(|x| u(x)).collect::<Result<_, _>>()?;
            Instr::Print(args)
        }
        "BLIST" => {
            let n = u(t[2])?;
            let elems = t[3..3 + n].iter().map(|x| u(x)).collect::<Result<_, _>>()?;
            Instr::Blist(u(t[1])?, elems)
        }
        "INDEX" => Instr::Index(u(t[1])?, u(t[2])?, u(t[3])?),
        "SETIDX" => Instr::SetIdx(u(t[1])?, u(t[2])?, u(t[3])?),
        "RET" => Instr::Ret(u(t[1])?),
        "HALT" => Instr::Halt,
        other => return Err(format!("unknown instruction {:?}", other)),
    })
}

fn parse_program(text: &str) -> Result<Program, String> {
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let header = lines.next().ok_or("empty IR")?;
    if !header.starts_with("ASHLOCK-IR") {
        return Err("not a Ashlock IR file".into());
    }
    let mut consts = Vec::new();
    let mut funcs: HashMap<String, Rc<Func>> = HashMap::new();
    let mut main: Option<Rc<Func>> = None;

    let mut pending = lines.next();
    while let Some(line) = pending {
        if let Some(rest) = line.strip_prefix("CONSTS ") {
            let n: usize = rest.trim().parse().map_err(|_| "bad CONSTS")?;
            for _ in 0..n {
                consts.push(parse_const(lines.next().ok_or("truncated consts")?)?);
            }
            pending = lines.next();
        } else if let Some(rest) = line.strip_prefix("FUNC ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let (name, nparams, nregs) = (parts[0].to_string(),
                parts[1].parse::<usize>().map_err(|e| e.to_string())?,
                parts[2].parse::<usize>().map_err(|e| e.to_string())?);
            let mut params = Vec::new();
            let mut param_tags = Vec::new();
            let mut code = Vec::new();
            loop {
                let l = lines.next().ok_or("truncated FUNC")?;
                if l == "ENDFUNC" {
                    break;
                } else if let Some(p) = l.strip_prefix("PARAM ") {
                    let mut it = p.split_whitespace();
                    params.push(it.next().unwrap_or("").to_string());
                    param_tags.push(it.next().unwrap_or("any").to_string());
                } else {
                    code.push(parse_instr(l)?);
                }
            }
            let _ = nparams;
            funcs.insert(name, Rc::new(Func { params, param_tags, nregs, code }));
            pending = lines.next();
        } else if let Some(rest) = line.strip_prefix("MAIN ") {
            let nregs: usize = rest.trim().parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
            let mut code = Vec::new();
            loop {
                let l = lines.next().ok_or("truncated MAIN")?;
                if l == "ENDMAIN" {
                    break;
                }
                code.push(parse_instr(l)?);
            }
            main = Some(Rc::new(Func { params: vec![], param_tags: vec![], nregs, code }));
            pending = lines.next();
        } else if line.is_empty() {
            pending = lines.next();
        } else {
            return Err(format!("unexpected line {:?}", line));
        }
    }
    Ok(Program { consts, funcs, main: main.ok_or("no MAIN")? })
}

// ---------------------------------------------------------------------------
// Interpreter
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Native tamper detection + responses
// ---------------------------------------------------------------------------
#[cfg(windows)]
fn debugger_present() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn IsDebuggerPresent() -> i32;
    }
    unsafe { IsDebuggerPresent() != 0 }
}

#[cfg(target_os = "linux")]
fn debugger_present() -> bool {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("TracerPid:") {
                return rest.trim().parse::<i64>().unwrap_or(0) != 0;
            }
        }
    }
    false
}

#[cfg(not(any(windows, target_os = "linux")))]
fn debugger_present() -> bool {
    false
}

/// Overwrite a file's contents with random gibberish, same length, kept
/// non-empty. Best-effort; mirrors package.scorch_file in Python.
fn scorch_file(path: &Option<String>) {
    let path = match path {
        Some(p) => p,
        None => return,
    };
    if let Ok(meta) = fs::metadata(path) {
        let size = std::cmp::max(meta.len() as usize, 64);
        let mut buf = vec![0u8; size];
        let _ = getrandom::getrandom(&mut buf);
        let _ = fs::write(path, &buf);
    }
}

struct RunCfg {
    triggers: Vec<String>,
    on_break: Vec<String>,
    ephemeral: bool,
    one_time: bool,
    artifact: Option<String>,
    config: Option<String>,
}

impl RunCfg {
    fn plaintext() -> RunCfg {
        RunCfg { triggers: vec![], on_break: vec![], ephemeral: false, one_time: false,
                 artifact: None, config: None }
    }
}

struct Interp {
    consts: Vec<Value>,
    funcs: HashMap<String, Rc<Func>>,
    globals: HashMap<String, Value>,
    cfg: RunCfg,
    /// JIT-compiled functions: name -> (per-param is_list, code pointer).
    compiled: HashMap<String, (Vec<bool>, *const u8)>,
}

/// Call a JIT-compiled function (arity 0..=6). Numeric args pass as f64; list
/// args pass as the f64 bit-pattern of a pointer to their RefCell<Vec<Value>>.
unsafe fn call_jit(is_list: &[bool], ptr: *const u8, args: &[Value]) -> f64 {
    let a: Vec<f64> = args
        .iter()
        .enumerate()
        .map(|(i, v)| {
            if is_list.get(i).copied().unwrap_or(false) {
                if let Value::List(rc) = v {
                    f64::from_bits(Rc::as_ptr(rc) as usize as u64)
                } else {
                    0.0
                }
            } else if let Value::Num(x) = v {
                *x
            } else {
                0.0
            }
        })
        .collect();
    match a.len() {
        0 => std::mem::transmute::<_, extern "C" fn() -> f64>(ptr)(),
        1 => std::mem::transmute::<_, extern "C" fn(f64) -> f64>(ptr)(a[0]),
        2 => std::mem::transmute::<_, extern "C" fn(f64, f64) -> f64>(ptr)(a[0], a[1]),
        3 => std::mem::transmute::<_, extern "C" fn(f64, f64, f64) -> f64>(ptr)(a[0], a[1], a[2]),
        4 => std::mem::transmute::<_, extern "C" fn(f64, f64, f64, f64) -> f64>(ptr)(a[0], a[1], a[2], a[3]),
        5 => std::mem::transmute::<_, extern "C" fn(f64, f64, f64, f64, f64) -> f64>(ptr)(a[0], a[1], a[2], a[3], a[4]),
        _ => std::mem::transmute::<_, extern "C" fn(f64, f64, f64, f64, f64, f64) -> f64>(ptr)(a[0], a[1], a[2], a[3], a[4], a[5]),
    }
}

impl Interp {
    fn run(prog: Program, cfg: RunCfg) -> Result<(), String> {
        let mut it = Interp {
            consts: prog.consts,
            funcs: prog.funcs,
            globals: HashMap::new(),
            cfg,
            compiled: HashMap::new(),
        };
        #[cfg(feature = "jit")]
        let _jit_keepalive = {
            let mut j = jit::Jit::new();
            j.compile_all(&it.funcs, &it.consts);
            it.compiled = j.fns.clone();
            j // kept alive for the duration of run() so code pointers stay valid
        };
        it.check()?; // pre-flight
        let main = prog.main.clone();
        let mut locals = HashMap::new();
        it.exec(&main, &mut locals, true)?;
        // Task completed successfully: honour lifecycle policy.
        if it.cfg.ephemeral {
            it.globals.clear();
        }
        if it.cfg.one_time {
            scorch_file(&it.cfg.artifact);
        }
        Ok(())
    }

    /// True if any armed trigger reports tampering. `ASHLOCK_TEST_FORCE_BREAK`
    /// is a documented test hook that simulates a detection when any trigger
    /// is armed (used by the test suite to exercise the response path).
    fn detect(&self) -> Option<String> {
        if self.cfg.triggers.is_empty() {
            return None;
        }
        // Test-only hook to exercise the response path; compiled out of release
        // builds (enable with `--features test-hooks`).
        #[cfg(feature = "test-hooks")]
        if std::env::var("ASHLOCK_TEST_FORCE_BREAK").is_ok() {
            return Some("test-force".into());
        }
        let wants_debugger = self.cfg.triggers.iter().any(|t| t == "debugger" || t == "retool");
        if wants_debugger && debugger_present() {
            return Some("debugger".into());
        }
        None
    }

    fn check(&mut self) -> Result<(), String> {
        if let Some(src) = self.detect() {
            return self.fire_break(&src);
        }
        Ok(())
    }

    fn fire_break(&mut self, source: &str) -> Result<(), String> {
        let mut abort = false;
        for action in self.cfg.on_break.clone() {
            match action.as_str() {
                "log" => eprintln!("[ashlock] BREAK: {}", source),
                "wipe" => self.globals.clear(), // IR v1 has no `secret` values yet
                "corrupt" => {
                    self.globals.clear();
                    abort = true;
                }
                "scorch" => {
                    self.globals.clear();
                    scorch_file(&self.cfg.artifact);
                    scorch_file(&self.cfg.config);
                    abort = true;
                }
                "halt" | "raise" => abort = true,
                _ => {}
            }
        }
        if abort {
            Err(format!("tamper response triggered by {}", source))
        } else {
            Ok(())
        }
    }

    fn exec(&mut self, func: &Func, locals: &mut HashMap<String, Value>, is_main: bool)
        -> Result<Value, String> {
        let mut regs: Vec<Value> = vec![Value::Null; func.nregs];
        let mut ip = 0usize;
        while ip < func.code.len() {
            let ins = &func.code[ip];
            ip += 1;
            match ins {
                Instr::Const(r, k) => regs[*r] = self.consts[*k].clone(),
                Instr::LoadV(r, name) => {
                    let v = if !is_main {
                        locals.get(name).or_else(|| self.globals.get(name))
                    } else {
                        self.globals.get(name)
                    };
                    regs[*r] = v.cloned().ok_or_else(|| format!("undefined variable {:?}", name))?;
                }
                Instr::StoreV(name, r) => {
                    let v = regs[*r].clone();
                    if is_main {
                        self.globals.insert(name.clone(), v);
                    } else {
                        locals.insert(name.clone(), v);
                    }
                }
                Instr::Binop(r, op, a, b) => regs[*r] = binop(op, &regs[*a], &regs[*b])?,
                Instr::Not(r, a) => regs[*r] = Value::Bool(!truthy(&regs[*a])),
                Instr::Neg(r, a) => regs[*r] = Value::Num(-as_num(&regs[*a])?),
                Instr::Jump(t) => {
                    if *t < ip {
                        self.check()?; // loop back-edge: a cheap, natural checkpoint
                    }
                    ip = *t;
                }
                Instr::Jf(a, t) => {
                    if !truthy(&regs[*a]) {
                        ip = *t;
                    }
                }
                Instr::Call(r, name, argregs) => {
                    self.check()?; // checkpoint on every call
                    let args: Vec<Value> = argregs.iter().map(|x| regs[*x].clone()).collect();
                    regs[*r] = self.call(name, args)?;
                }
                Instr::Print(argregs) => {
                    let parts: Vec<String> = argregs.iter().map(|x| display(&regs[*x], false)).collect();
                    println!("{}", parts.join(" "));
                }
                Instr::Blist(r, elems) => {
                    let v: Vec<Value> = elems.iter().map(|x| regs[*x].clone()).collect();
                    regs[*r] = Value::List(Rc::new(RefCell::new(v)));
                }
                Instr::Index(r, o, i) => regs[*r] = index(&regs[*o], &regs[*i])?,
                Instr::SetIdx(o, i, v) => set_index(&regs[*o], &regs[*i], regs[*v].clone())?,
                Instr::Ret(a) => return Ok(regs[*a].clone()),
                Instr::Halt => return Ok(Value::Null),
            }
        }
        Ok(Value::Null)
    }

    fn call(&mut self, name: &str, args: Vec<Value>) -> Result<Value, String> {
        // Fast path: a JIT-compiled function whose args match its param kinds.
        if let Some((is_list, ptr)) = self.compiled.get(name) {
            if is_list.len() == args.len()
                && args.iter().zip(is_list).all(|(v, &l)| {
                    if l { matches!(v, Value::List(_)) } else { matches!(v, Value::Num(_)) }
                })
            {
                let r = unsafe { call_jit(is_list, *ptr, &args) };
                return Ok(Value::Num(r));
            }
        }
        if let Some(func) = self.funcs.get(name).cloned() {
            if func.params.len() != args.len() {
                return Err(format!("{}() expects {} args, got {}", name, func.params.len(), args.len()));
            }
            let mut locals: HashMap<String, Value> = func.params.iter().cloned().zip(args).collect();
            self.exec(&func, &mut locals, false)
        } else {
            call_builtin(name, &args)
        }
    }
}

fn usage() -> ! {
    eprintln!("usage: ashlock-rt [run] <program.cir | program.cby> [--config <file>]");
    process::exit(2);
}

fn main() {
    // Args: optional `run`, a file, and optional `--config <path>`.
    let argv: Vec<String> = std::env::args().skip(1).collect();

    match argv.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("ashlock-rt {} (jit: {})", env!("CARGO_PKG_VERSION"), cfg!(feature = "jit"));
            return;
        }
        Some("--help") | Some("-h") => {
            println!("usage: ashlock-rt [run] <program.cir | program.cby> [--config <file>]");
            println!("       ashlock-rt --version");
            return;
        }
        _ => {}
    }

    #[cfg(feature = "jit")]
    if argv.first().map(String::as_str) == Some("--jit-smoke") {
        println!("jit-smoke = {}", jit::smoke());
        return;
    }

    let mut file: Option<String> = None;
    let mut config: Option<String> = None;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "run" => {}
            "--config" => {
                i += 1;
                config = Some(argv.get(i).cloned().unwrap_or_else(|| usage()));
            }
            other => file = Some(other.to_string()),
        }
        i += 1;
    }
    let path = file.unwrap_or_else(|| usage());

    let raw = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ashlock-rt: cannot read {}: {}", path, e);
            process::exit(2);
        }
    };

    // A .cir starts with the IR header; anything else is treated as a .cby.
    let (mut ir_text, cfg): (String, RunCfg) = if raw.trim_start().starts_with("ASHLOCK-IR") {
        (raw, RunCfg::plaintext())
    } else {
        let cfg_bytes = match config.as_ref().map(fs::read) {
            Some(Ok(b)) => Some(b),
            Some(Err(e)) => {
                eprintln!("ashlock-rt: cannot read config: {}", e);
                process::exit(2);
            }
            None => None,
        };
        match cby::decrypt(&raw, cfg_bytes.as_deref()) {
            Ok(loaded) => (
                loaded.ir_text,
                RunCfg {
                    triggers: loaded.triggers,
                    on_break: loaded.on_break,
                    ephemeral: loaded.ephemeral,
                    one_time: loaded.one_time,
                    artifact: Some(path.clone()),
                    config: config.clone(),
                },
            ),
            Err(e) => {
                eprintln!("ashlock-rt: REFUSING TO RUN: {}", e);
                process::exit(3);
            }
        }
    };

    let prog = match parse_program(&ir_text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ashlock-rt: REFUSING TO RUN: {}", e);
            process::exit(3);
        }
    };
    // Hardening: wipe the decrypted program text from memory once parsed, so
    // the plaintext IR does not linger in RAM for the rest of the run.
    unsafe {
        for byte in ir_text.as_bytes_mut() {
            *byte = 0;
        }
    }
    drop(ir_text);

    if let Err(e) = Interp::run(prog, cfg) {
        eprintln!("ashlock-rt: TERMINATED: {}", e);
        process::exit(3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn num(n: f64) -> Value {
        Value::Num(n)
    }
    fn list(xs: &[f64]) -> Value {
        Value::List(Rc::new(RefCell::new(xs.iter().map(|x| Value::Num(*x)).collect())))
    }

    #[test]
    fn list_equality_is_structural() {
        assert!(values_eq(&list(&[1.0, 2.0]), &list(&[1.0, 2.0])));
        assert!(!values_eq(&list(&[1.0, 2.0]), &list(&[1.0, 3.0])));
        assert!(!values_eq(&list(&[1.0]), &list(&[1.0, 2.0])));
    }

    #[test]
    fn nested_list_equality() {
        let a = Value::List(Rc::new(RefCell::new(vec![list(&[1.0]), num(2.0)])));
        let b = Value::List(Rc::new(RefCell::new(vec![list(&[1.0]), num(2.0)])));
        assert!(values_eq(&a, &b));
    }

    #[test]
    fn zero_divisors_error() {
        assert!(binop(&BinOp::Div, &num(5.0), &num(0.0)).is_err());
        assert!(binop(&BinOp::FDiv, &num(5.0), &num(0.0)).is_err());
        assert!(binop(&BinOp::Mod, &num(5.0), &num(0.0)).is_err());
    }

    #[test]
    fn modulo_follows_divisor_sign() {
        match binop(&BinOp::Mod, &num(-5.0), &num(3.0)).unwrap() {
            Value::Num(n) => assert_eq!(n, 1.0), // Python-style: (-5) % 3 == 1
            _ => panic!("expected a number"),
        }
    }

    // Parity fixtures (tests/fixtures/*.tsv): expected values are produced by
    // the Python reference (vm.py `_display` and CPython float `%` / `//`),
    // keyed by exact IEEE-754 bit patterns so no double is lost crossing the
    // boundary. To regenerate, emit lines of `{bits:016x}\t{python_display}`
    // for float_display.tsv and `{xbits}\t{ybits}\t{(x%y)bits}\t{(x//y)bits}`
    // for float_modfloor.tsv from a spread of random and edge-case doubles.
    fn f(hex: &str) -> f64 {
        f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
    }

    #[test]
    fn int_text_parsing_matches_python_spec() {
        // Accepted, with the canonical result.
        for (s, want) in [
            ("42", 42i64), ("  42 ", 42), ("+5", 5), ("-7", -7),
            ("1_000", 1000), ("1_000_000", 1_000_000), ("-2_048", -2048), ("0", 0),
        ] {
            assert_eq!(parse_int_text(s), Ok(want), "parse_int_text({s:?})");
        }
        // Rejected: empty, sign-only, bad underscores, unicode/full-width, junk.
        for s in ["", "   ", "+", "_1", "1_", "1__0", "1.0", "0x10", "१२", "１２", "12a", "abc"] {
            assert_eq!(parse_int_text(s), Err(()), "parse_int_text({s:?}) should fail");
        }
    }

    #[test]
    fn number_formatting_matches_python() {
        let data = include_str!("../tests/fixtures/float_display.tsv");
        let mut n = 0;
        for line in data.lines().filter(|l| !l.is_empty()) {
            let (bits, want) = line.split_once('\t').expect("bits<TAB>expected");
            let got = fmt_num(f(bits));
            assert_eq!(got, want, "fmt_num for bits {bits}");
            n += 1;
        }
        assert!(n > 1000, "fixture should be substantial, got {n}");
    }

    #[test]
    fn modulo_and_floordiv_match_python() {
        let data = include_str!("../tests/fixtures/float_modfloor.tsv");
        let mut n = 0;
        for line in data.lines().filter(|l| !l.is_empty()) {
            let mut it = line.split('\t');
            let x = f(it.next().unwrap());
            let y = f(it.next().unwrap());
            let want_mod = f(it.next().unwrap());
            let want_fdiv = f(it.next().unwrap());
            // Compare by bits so signed zero and NaN-free exactness are checked.
            assert_eq!(
                py_mod(x, y).to_bits(),
                want_mod.to_bits(),
                "{x} % {y}: got {}, want {}",
                py_mod(x, y),
                want_mod
            );
            assert_eq!(
                py_floordiv(x, y).to_bits(),
                want_fdiv.to_bits(),
                "{x} // {y}: got {}, want {}",
                py_floordiv(x, y),
                want_fdiv
            );
            n += 1;
        }
        assert!(n > 1000, "fixture should be substantial, got {n}");
    }
}
