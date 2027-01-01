//! Cranelift JIT backend (feature `jit`). Phase 2 of the native backend.
//!
//! Compiles numeric functions to native code - arithmetic, comparisons,
//! branches, loops, inline `abs`/`int`, calls/recursion between JIT functions,
//! and **numeric array params** (`a: [num]`): `len(a)`, `a[i]`, and `a[i] = x`
//! lower to calls into small runtime helpers. Anything else (strings, maps,
//! list literals, print, `pow`, list locals) falls back to the interpreter.
//!
//! ABI: every JIT function takes and returns `f64`. A list argument is smuggled
//! as the f64 bit-pattern of a pointer to its `RefCell<Vec<Value>>`, which the
//! function bitcasts back to a pointer for the helper calls. So the interpreter
//! can still dispatch by arity (see `call_jit` in main.rs).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use cranelift_codegen::ir::condcodes::FloatCC;
use cranelift_codegen::ir::{types, AbiParam, Block, InstBuilder, MemFlags, Signature, Value as CValue};
use cranelift_codegen::settings;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{FuncId, Linkage, Module};

use crate::{BinOp, Func, Instr, Value};

const INLINE_BUILTINS: [&str; 2] = ["abs", "int"];

// --- runtime helpers the JIT calls for array access -----------------------
extern "C" fn cl_len(p: i64) -> f64 {
    unsafe { (*(p as usize as *const RefCell<Vec<Value>>)).borrow().len() as f64 }
}
extern "C" fn cl_get(p: i64, idx: f64) -> f64 {
    unsafe {
        let b = (*(p as usize as *const RefCell<Vec<Value>>)).borrow();
        let len = b.len() as i64;
        let mut i = idx as i64;
        if i < 0 {
            i += len;
        }
        if i < 0 || i >= len {
            return 0.0;
        }
        match &b[i as usize] {
            Value::Num(x) => *x,
            Value::Bool(t) => if *t { 1.0 } else { 0.0 },
            _ => 0.0,
        }
    }
}
extern "C" fn cl_set(p: i64, idx: f64, val: f64) {
    unsafe {
        let mut b = (*(p as usize as *const RefCell<Vec<Value>>)).borrow_mut();
        let len = b.len() as i64;
        let mut i = idx as i64;
        if i < 0 {
            i += len;
        }
        if i >= 0 && i < len {
            b[i as usize] = Value::Num(val);
        }
    }
}

pub struct Jit {
    module: JITModule,
    /// name -> (per-param is_list flags, code pointer).
    pub fns: HashMap<String, (Vec<bool>, *const u8)>,
    helpers: Option<(FuncId, FuncId, FuncId)>, // len, get, set
}

impl Jit {
    pub fn new() -> Jit {
        let isa_builder = cranelift_native::builder().expect("host ISA");
        let flags = settings::Flags::new(settings::builder());
        let isa = isa_builder.finish(flags).expect("isa finish");
        let mut builder = JITBuilder::with_isa(isa, cranelift_module::default_libcall_names());
        builder.symbol("ashlock_list_len", cl_len as *const u8);
        builder.symbol("ashlock_list_get", cl_get as *const u8);
        builder.symbol("ashlock_list_set", cl_set as *const u8);
        Jit { module: JITModule::new(builder), fns: HashMap::new(), helpers: None }
    }

    fn declare_helpers(&mut self) {
        let mut len_sig = self.module.make_signature();
        len_sig.params.push(AbiParam::new(types::I64));
        len_sig.returns.push(AbiParam::new(types::F64));
        let mut get_sig = self.module.make_signature();
        get_sig.params.push(AbiParam::new(types::I64));
        get_sig.params.push(AbiParam::new(types::F64));
        get_sig.returns.push(AbiParam::new(types::F64));
        let mut set_sig = self.module.make_signature();
        set_sig.params.push(AbiParam::new(types::I64));
        set_sig.params.push(AbiParam::new(types::F64));
        set_sig.params.push(AbiParam::new(types::F64));
        let l = self.module.declare_function("ashlock_list_len", Linkage::Import, &len_sig).unwrap();
        let g = self.module.declare_function("ashlock_list_get", Linkage::Import, &get_sig).unwrap();
        let s = self.module.declare_function("ashlock_list_set", Linkage::Import, &set_sig).unwrap();
        self.helpers = Some((l, g, s));
    }

    pub fn compile_all(&mut self, funcs: &HashMap<String, Rc<Func>>, consts: &[Value]) {
        let debug = std::env::var("ASHLOCK_JIT_DEBUG").is_ok();
        self.declare_helpers();

        let mut base: HashMap<String, Vec<(String, usize)>> = HashMap::new();
        for (name, f) in funcs {
            if f.params.len() > 6 {
                continue;
            }
            match analyze(f, consts) {
                Some(targets) => {
                    base.insert(name.clone(), targets);
                }
                None => {
                    if debug {
                        eprintln!("[jit] skip {} (ineligible)", name);
                    }
                }
            }
        }

        // Fixpoint: a candidate stays only if every user-call target also JITs,
        // with matching arity and no list params (JIT calls pass numbers only).
        let mut cand: HashSet<String> = base.keys().cloned().collect();
        loop {
            let mut changed = false;
            for name in cand.iter().cloned().collect::<Vec<_>>() {
                let ok = base[&name].iter().all(|(t, argc)| {
                    cand.contains(t)
                        && funcs.get(t).map_or(false, |g| {
                            g.params.len() == *argc && g.param_tags.iter().all(|k| k != "list")
                        })
                });
                if !ok {
                    cand.remove(&name);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        if cand.is_empty() {
            return;
        }

        let mut ids: HashMap<String, FuncId> = HashMap::new();
        for name in &cand {
            let sig = self.num_sig(funcs[name].params.len());
            if let Ok(id) = self.module.declare_function(name, Linkage::Export, &sig) {
                ids.insert(name.clone(), id);
            }
        }

        let mut done: Vec<String> = Vec::new();
        for name in cand.iter().cloned().collect::<Vec<_>>() {
            if !ids.contains_key(&name) {
                continue;
            }
            match self.compile_one(&name, &funcs[&name], consts, &ids) {
                Ok(()) => {
                    if debug {
                        eprintln!("[jit] compiled {}", name);
                    }
                    done.push(name);
                }
                Err(e) => {
                    if debug {
                        eprintln!("[jit] FAILED {}: {}", name, e);
                    }
                }
            }
        }
        if done.is_empty() {
            return;
        }
        if let Err(e) = self.module.finalize_definitions() {
            if debug {
                eprintln!("[jit] finalize failed: {}", e);
            }
            return;
        }
        for name in done {
            let code = self.module.get_finalized_function(ids[&name]);
            let is_list: Vec<bool> = funcs[&name].param_tags.iter().map(|t| t == "list").collect();
            self.fns.insert(name.clone(), (is_list, code));
        }
    }

    fn num_sig(&self, arity: usize) -> Signature {
        let mut sig = self.module.make_signature();
        for _ in 0..arity {
            sig.params.push(AbiParam::new(types::F64));
        }
        sig.returns.push(AbiParam::new(types::F64));
        sig
    }

    fn compile_one(
        &mut self,
        name: &str,
        f: &Func,
        consts: &[Value],
        ids: &HashMap<String, FuncId>,
    ) -> Result<(), String> {
        let id = ids[name];
        let (len_id, get_id, set_id) = self.helpers.unwrap();
        let mut ctx = self.module.make_context();
        ctx.func.signature = self.num_sig(f.params.len());

        let list_params: HashSet<&str> = f
            .params
            .iter()
            .zip(f.param_tags.iter())
            .filter(|(_, t)| t.as_str() == "list")
            .map(|(p, _)| p.as_str())
            .collect();
        let reg_ptr = reg_ptr_map(f, &list_params);

        let mut fctx = FunctionBuilderContext::new();
        let mut fref_cache: HashMap<FuncId, cranelift_codegen::ir::FuncRef> = HashMap::new();
        {
            let mut b = FunctionBuilder::new(&mut ctx.func, &mut fctx);
            let flags = MemFlags::new();

            let mut next = 0u32;
            let mut reg_vars: Vec<Variable> = Vec::with_capacity(f.nregs);
            for r in 0..f.nregs {
                let v = Variable::from_u32(next);
                next += 1;
                b.declare_var(v, if reg_ptr[r] { types::I64 } else { types::F64 });
                reg_vars.push(v);
            }
            let mut local_names: HashSet<String> = f.params.iter().cloned().collect();
            for ins in &f.code {
                if let Instr::StoreV(n, _) = ins {
                    local_names.insert(n.clone());
                }
            }
            let mut name_vars: HashMap<String, Variable> = HashMap::new();
            for n in &local_names {
                let v = Variable::from_u32(next);
                next += 1;
                let ty = if list_params.contains(n.as_str()) { types::I64 } else { types::F64 };
                b.declare_var(v, ty);
                name_vars.insert(n.clone(), v);
            }

            let n = f.code.len();
            let mut leader = vec![false; n + 1];
            leader[0] = true;
            for (i, ins) in f.code.iter().enumerate() {
                if let Instr::Jump(t) | Instr::Jf(_, t) = ins {
                    leader[*t] = true;
                    leader[i + 1] = true;
                }
            }
            let mut blocks: HashMap<usize, Block> = HashMap::new();
            for (i, is_leader) in leader.iter().enumerate() {
                if *is_leader {
                    blocks.insert(i, b.create_block());
                }
            }

            let entry = blocks[&0];
            b.append_block_params_for_function_params(entry);
            b.switch_to_block(entry);
            let pvals: Vec<CValue> = b.block_params(entry).to_vec();
            let fzero = b.ins().f64const(0.0);
            let izero = b.ins().iconst(types::I64, 0);
            for (r, v) in reg_vars.iter().enumerate() {
                b.def_var(*v, if reg_ptr[r] { izero } else { fzero });
            }
            for (nm, v) in &name_vars {
                b.def_var(*v, if list_params.contains(nm.as_str()) { izero } else { fzero });
            }
            for (i, p) in f.params.iter().enumerate() {
                if list_params.contains(p.as_str()) {
                    let ptr = b.ins().bitcast(types::I64, flags, pvals[i]); // f64 bits -> ptr
                    b.def_var(name_vars[p], ptr);
                } else {
                    b.def_var(name_vars[p], pvals[i]);
                }
            }

            let getc = |k: usize| -> f64 {
                match &consts[k] {
                    Value::Num(x) => *x,
                    Value::Bool(true) => 1.0,
                    _ => 0.0,
                }
            };

            let mut terminated = false;
            let mut ip = 0usize;
            while ip < n {
                if ip != 0 && leader[ip] {
                    if !terminated {
                        b.ins().jump(blocks[&ip], &[]);
                    }
                    b.switch_to_block(blocks[&ip]);
                    terminated = false;
                }
                if terminated {
                    ip += 1;
                    continue;
                }
                match &f.code[ip] {
                    Instr::Const(r, k) => {
                        let c = b.ins().f64const(getc(*k));
                        b.def_var(reg_vars[*r], c);
                    }
                    Instr::LoadV(r, nm) => {
                        let v = b.use_var(name_vars[nm]);
                        b.def_var(reg_vars[*r], v);
                    }
                    Instr::StoreV(nm, r) => {
                        let v = b.use_var(reg_vars[*r]);
                        b.def_var(name_vars[nm], v);
                    }
                    Instr::Binop(r, op, a, c) => {
                        let x = b.use_var(reg_vars[*a]);
                        let y = b.use_var(reg_vars[*c]);
                        let res = emit_binop(&mut b, op, x, y);
                        b.def_var(reg_vars[*r], res);
                    }
                    Instr::Neg(r, a) => {
                        let x = b.use_var(reg_vars[*a]);
                        let nv = b.ins().fneg(x);
                        b.def_var(reg_vars[*r], nv);
                    }
                    Instr::Not(r, a) => {
                        let x = b.use_var(reg_vars[*a]);
                        let z = b.ins().f64const(0.0);
                        let c = b.ins().fcmp(FloatCC::Equal, x, z);
                        let fv = b.ins().fcvt_from_uint(types::F64, c);
                        b.def_var(reg_vars[*r], fv);
                    }
                    Instr::Index(r, o, idx) => {
                        let p = b.use_var(reg_vars[*o]);
                        let i = b.use_var(reg_vars[*idx]);
                        let fref = *fref_cache
                            .entry(get_id)
                            .or_insert_with(|| self.module.declare_func_in_func(get_id, b.func));
                        let call = b.ins().call(fref, &[p, i]);
                        let res = b.inst_results(call)[0];
                        b.def_var(reg_vars[*r], res);
                    }
                    Instr::SetIdx(o, idx, val) => {
                        let p = b.use_var(reg_vars[*o]);
                        let i = b.use_var(reg_vars[*idx]);
                        let v = b.use_var(reg_vars[*val]);
                        let fref = *fref_cache
                            .entry(set_id)
                            .or_insert_with(|| self.module.declare_func_in_func(set_id, b.func));
                        b.ins().call(fref, &[p, i, v]);
                    }
                    Instr::Call(r, fname, argregs) => {
                        if fname == "len" {
                            let p = b.use_var(reg_vars[argregs[0]]);
                            let fref = *fref_cache
                                .entry(len_id)
                                .or_insert_with(|| self.module.declare_func_in_func(len_id, b.func));
                            let call = b.ins().call(fref, &[p]);
                            let res = b.inst_results(call)[0];
                            b.def_var(reg_vars[*r], res);
                        } else if fname == "abs" {
                            let x = b.use_var(reg_vars[argregs[0]]);
                            let v = b.ins().fabs(x);
                            b.def_var(reg_vars[*r], v);
                        } else if fname == "int" {
                            let x = b.use_var(reg_vars[argregs[0]]);
                            let v = b.ins().trunc(x);
                            b.def_var(reg_vars[*r], v);
                        } else {
                            let cid = ids[fname];
                            let args: Vec<CValue> =
                                argregs.iter().map(|x| b.use_var(reg_vars[*x])).collect();
                            let fref = *fref_cache
                                .entry(cid)
                                .or_insert_with(|| self.module.declare_func_in_func(cid, b.func));
                            let call = b.ins().call(fref, &args);
                            let res = b.inst_results(call)[0];
                            b.def_var(reg_vars[*r], res);
                        }
                    }
                    Instr::Jump(t) => {
                        b.ins().jump(blocks[t], &[]);
                        terminated = true;
                    }
                    Instr::Jf(a, t) => {
                        let x = b.use_var(reg_vars[*a]);
                        let z = b.ins().f64const(0.0);
                        let cond = b.ins().fcmp(FloatCC::NotEqual, x, z);
                        b.ins().brif(cond, blocks[&(ip + 1)], &[], blocks[t], &[]);
                        terminated = true;
                    }
                    Instr::Ret(a) => {
                        let x = b.use_var(reg_vars[*a]);
                        b.ins().return_(&[x]);
                        terminated = true;
                    }
                    _ => {}
                }
                ip += 1;
            }
            if !terminated {
                let z = b.ins().f64const(0.0);
                b.ins().return_(&[z]);
            }
            if let Some(bn) = blocks.get(&n) {
                b.switch_to_block(*bn);
                let z = b.ins().f64const(0.0);
                b.ins().return_(&[z]);
            }
            b.seal_all_blocks();
            b.finalize();
        }

        if let Err(e) = self.module.define_function(id, &mut ctx) {
            if std::env::var("ASHLOCK_JIT_DEBUG").is_ok() {
                eprintln!("[jit] {} CLIF:\n{}", name, ctx.func.display());
            }
            self.module.clear_context(&mut ctx);
            return Err(format!("{:?}", e));
        }
        self.module.clear_context(&mut ctx);
        Ok(())
    }
}

fn emit_binop(b: &mut FunctionBuilder, op: &BinOp, x: CValue, y: CValue) -> CValue {
    match op {
        BinOp::Add => b.ins().fadd(x, y),
        BinOp::Sub => b.ins().fsub(x, y),
        BinOp::Mul => b.ins().fmul(x, y),
        BinOp::Div => b.ins().fdiv(x, y),
        BinOp::FDiv => {
            let d = b.ins().fdiv(x, y);
            b.ins().floor(d)
        }
        BinOp::Mod => {
            let d = b.ins().fdiv(x, y);
            let fl = b.ins().floor(d);
            let m = b.ins().fmul(y, fl);
            b.ins().fsub(x, m)
        }
        BinOp::Pow => unreachable!("pow is excluded by analyze()"),
        BinOp::Eq => cmp(b, FloatCC::Equal, x, y),
        BinOp::Ne => cmp(b, FloatCC::NotEqual, x, y),
        BinOp::Lt => cmp(b, FloatCC::LessThan, x, y),
        BinOp::Le => cmp(b, FloatCC::LessThanOrEqual, x, y),
        BinOp::Gt => cmp(b, FloatCC::GreaterThan, x, y),
        BinOp::Ge => cmp(b, FloatCC::GreaterThanOrEqual, x, y),
    }
}

fn cmp(b: &mut FunctionBuilder, cc: FloatCC, x: CValue, y: CValue) -> CValue {
    let c = b.ins().fcmp(cc, x, y);
    b.ins().fcvt_from_uint(types::F64, c)
}

/// A register is a list pointer iff it was defined by `LOADV <list-param>`.
/// IR temporaries are single-assignment, so one pass suffices.
fn reg_ptr_map(f: &Func, list_params: &HashSet<&str>) -> Vec<bool> {
    let mut ptr = vec![false; f.nregs];
    for ins in &f.code {
        if let Instr::LoadV(r, name) = ins {
            if list_params.contains(name.as_str()) {
                ptr[*r] = true;
            }
        }
    }
    ptr
}

/// Returns user-function call targets if `f` is numeric-JIT-able, else None.
/// Pointer registers (from list params) may be used only as an INDEX/SETIDX
/// object or the single argument of `len`.
fn analyze(f: &Func, consts: &[Value]) -> Option<Vec<(String, usize)>> {
    // Params must be numeric or list (not str/map/etc). `any` -> numeric.
    for t in &f.param_tags {
        if t == "map" || t == "str" {
            return None;
        }
    }
    let list_params: HashSet<&str> = f
        .params
        .iter()
        .zip(f.param_tags.iter())
        .filter(|(_, t)| t.as_str() == "list")
        .map(|(p, _)| p.as_str())
        .collect();
    let ptr = reg_ptr_map(f, &list_params);
    let is_ptr = |r: usize| ptr.get(r).copied().unwrap_or(false);

    let mut targets = Vec::new();
    for ins in &f.code {
        match ins {
            Instr::Const(_, k) => match &consts[*k] {
                Value::Num(_) | Value::Bool(_) | Value::Null => {}
                _ => return None,
            },
            Instr::LoadV(_, n) => {
                if !list_params.contains(n.as_str()) && !is_local(f, n) {
                    return None; // reads a global the JIT can't see
                }
            }
            Instr::StoreV(_, r) => {
                if is_ptr(*r) {
                    return None; // no storing list pointers into locals
                }
            }
            Instr::Binop(_, op, a, c) => {
                // Pow is not lowered. Div/FDiv/Mod diverge on divide-by-zero: the
                // interpreter raises an error, but a bare fdiv/frem would yield
                // inf/NaN, so keep those functions on the interpreter.
                if matches!(op, BinOp::Pow | BinOp::Div | BinOp::FDiv | BinOp::Mod)
                    || is_ptr(*a)
                    || is_ptr(*c)
                {
                    return None;
                }
            }
            Instr::Neg(_, a) | Instr::Not(_, a) => {
                if is_ptr(*a) {
                    return None;
                }
            }
            Instr::Index(_, o, idx) => {
                if !is_ptr(*o) || is_ptr(*idx) {
                    return None; // only list-param indexing; numeric index
                }
            }
            Instr::SetIdx(o, idx, val) => {
                if !is_ptr(*o) || is_ptr(*idx) || is_ptr(*val) {
                    return None;
                }
            }
            Instr::Jf(a, _) => {
                if is_ptr(*a) {
                    return None;
                }
            }
            Instr::Ret(a) => {
                if is_ptr(*a) {
                    return None; // cannot return a list
                }
            }
            Instr::Call(_, fname, args) => {
                if fname == "len" {
                    if args.len() != 1 || !is_ptr(args[0]) {
                        return None;
                    }
                } else if INLINE_BUILTINS.contains(&fname.as_str()) {
                    if args.len() != 1 || is_ptr(args[0]) {
                        return None;
                    }
                } else if matches!(fname.as_str(), "str" | "min" | "max" | "range") {
                    return None;
                } else {
                    if args.iter().any(|a| is_ptr(*a)) {
                        return None; // JIT calls pass numbers only
                    }
                    targets.push((fname.clone(), args.len()));
                }
            }
            Instr::Jump(_) => {}
            _ => return None, // Print / Blist / Halt
        }
    }
    // A JIT function returns f64, so a returned boolean would print as 1/0 and a
    // returned/implicit null as 0, diverging from the interpreter (true/false/
    // null). Keep any function that can return a non-number on the interpreter.
    if returns_nonnumber(f, consts) {
        return None;
    }
    Some(targets)
}

/// True if `f` can return a boolean or null (or never returns a value), which
/// the f64 JIT ABI cannot represent faithfully. Branch-only comparisons are
/// fine; only a value that reaches a `Ret` matters.
fn returns_nonnumber(f: &Func, consts: &[Value]) -> bool {
    // IR temporaries are single-assignment: reg -> defining instruction index.
    let mut def: Vec<Option<usize>> = vec![None; f.nregs];
    for (i, ins) in f.code.iter().enumerate() {
        match ins {
            Instr::Const(r, _)
            | Instr::LoadV(r, _)
            | Instr::Binop(r, _, _, _)
            | Instr::Neg(r, _)
            | Instr::Not(r, _)
            | Instr::Index(r, _, _)
            | Instr::Call(r, _, _) => {
                if let Some(slot) = def.get_mut(*r) {
                    *slot = Some(i);
                }
            }
            _ => {}
        }
    }

    // Is register `r` a bool/null, given the set of locals that can hold one?
    let reg_nonnum = |r: usize, tainted: &HashSet<String>| -> bool {
        match def.get(r).copied().flatten() {
            Some(i) => match &f.code[i] {
                Instr::Const(_, k) => {
                    matches!(consts.get(*k), Some(Value::Bool(_)) | Some(Value::Null))
                }
                Instr::Binop(_, op, _, _) => matches!(
                    op,
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
                ),
                Instr::Not(_, _) => true,
                Instr::LoadV(_, nm) => tainted.contains(nm),
                _ => false,
            },
            None => false,
        }
    };

    // Locals that can hold a bool/null: fixpoint over every `StoreV`.
    let mut tainted: HashSet<String> = HashSet::new();
    loop {
        let mut changed = false;
        for ins in &f.code {
            if let Instr::StoreV(name, r) = ins {
                if !tainted.contains(name) && reg_nonnum(*r, &tainted) {
                    tainted.insert(name.clone());
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Only reachable returns matter. irgen appends a dead `return null` after a
    // real terminator; counting it would reject every function. Mirror
    // compile_one's dead-code skipping to find which instructions are live.
    let n = f.code.len();
    let mut leader = vec![false; n + 1];
    leader[0] = true;
    for (i, ins) in f.code.iter().enumerate() {
        if let Instr::Jump(t) | Instr::Jf(_, t) = ins {
            leader[*t] = true;
            leader[i + 1] = true;
        }
    }
    let mut reachable = vec![false; n];
    let mut terminated = false;
    for i in 0..n {
        if leader[i] {
            terminated = false;
        }
        if !terminated {
            reachable[i] = true;
        }
        if matches!(f.code[i], Instr::Jump(_) | Instr::Jf(_, _) | Instr::Ret(_)) {
            terminated = true;
        }
    }

    let mut has_ret = false;
    for (i, ins) in f.code.iter().enumerate() {
        if let Instr::Ret(a) = ins {
            if !reachable[i] {
                continue;
            }
            has_ret = true;
            if reg_nonnum(*a, &tainted) {
                return true;
            }
        }
    }
    !has_ret
}

fn is_local(f: &Func, name: &str) -> bool {
    f.params.iter().any(|p| p == name)
        || f.code.iter().any(|ins| matches!(ins, Instr::StoreV(n, _) if n == name))
}

/// JIT-compile `fn() -> i64 { 42 }` and call it (toolchain smoke test).
pub fn smoke() -> i64 {
    let isa_builder = cranelift_native::builder().expect("host ISA");
    let flags = settings::Flags::new(settings::builder());
    let isa = isa_builder.finish(flags).expect("isa finish");
    let builder = JITBuilder::with_isa(isa, cranelift_module::default_libcall_names());
    let mut module = JITModule::new(builder);
    let mut ctx = module.make_context();
    ctx.func.signature.returns.push(AbiParam::new(types::I64));
    let mut fctx = FunctionBuilderContext::new();
    {
        let mut b = FunctionBuilder::new(&mut ctx.func, &mut fctx);
        let block = b.create_block();
        b.switch_to_block(block);
        b.seal_block(block);
        let v = b.ins().iconst(types::I64, 42);
        b.ins().return_(&[v]);
        b.finalize();
    }
    let id = module.declare_function("smoke", Linkage::Export, &ctx.func.signature).unwrap();
    module.define_function(id, &mut ctx).unwrap();
    module.clear_context(&mut ctx);
    module.finalize_definitions().unwrap();
    let code = module.get_finalized_function(id);
    let f = unsafe { std::mem::transmute::<_, extern "C" fn() -> i64>(code) };
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn func(nregs: usize, code: Vec<Instr>) -> Func {
        Func { params: vec![], param_tags: vec![], nregs, code }
    }

    #[test]
    fn numeric_return_is_eligible() {
        // r2 = r0 + r1 ; ret r2
        let code = vec![
            Instr::Const(0, 0),
            Instr::Const(1, 1),
            Instr::Binop(2, BinOp::Add, 0, 1),
            Instr::Ret(2),
        ];
        let consts = vec![Value::Num(1.0), Value::Num(2.0)];
        assert!(!returns_nonnumber(&func(3, code), &consts));
    }

    #[test]
    fn returned_comparison_is_rejected() {
        // r2 = r0 > r1 ; ret r2   (the `predicate` bug: would print 1, not true)
        let code = vec![
            Instr::Const(0, 0),
            Instr::Const(1, 1),
            Instr::Binop(2, BinOp::Gt, 0, 1),
            Instr::Ret(2),
        ];
        let consts = vec![Value::Num(3.0), Value::Num(0.0)];
        assert!(returns_nonnumber(&func(3, code), &consts));
    }

    #[test]
    fn returned_null_is_rejected() {
        // ret (null const)   (the `empty_return` bug: would print 0, not null)
        let code = vec![Instr::Const(0, 0), Instr::Ret(0)];
        let consts = vec![Value::Null];
        assert!(returns_nonnumber(&func(1, code), &consts));
    }

    #[test]
    fn branch_only_comparison_is_eligible() {
        // r2 = r0 > r1 ; jf r2 -> 5 ; ret r0 ; ret r1  (comparison only branches)
        let code = vec![
            Instr::Const(0, 0),
            Instr::Const(1, 1),
            Instr::Binop(2, BinOp::Gt, 0, 1),
            Instr::Jf(2, 5),
            Instr::Ret(0),
            Instr::Ret(1),
        ];
        let consts = vec![Value::Num(3.0), Value::Num(0.0)];
        assert!(!returns_nonnumber(&func(3, code), &consts));
    }

    #[test]
    fn boolean_via_local_is_rejected() {
        // b = (r0 > r1) ; ret (load b)
        let code = vec![
            Instr::Const(0, 0),
            Instr::Const(1, 1),
            Instr::Binop(2, BinOp::Gt, 0, 1),
            Instr::StoreV("b".into(), 2),
            Instr::LoadV(3, "b".into()),
            Instr::Ret(3),
        ];
        let consts = vec![Value::Num(3.0), Value::Num(0.0)];
        assert!(returns_nonnumber(&func(4, code), &consts));
    }

    #[test]
    fn analyze_rejects_division() {
        // r2 = a / b ; ret r2
        let code = vec![
            Instr::LoadV(0, "a".into()),
            Instr::LoadV(1, "b".into()),
            Instr::Binop(2, BinOp::Div, 0, 1),
            Instr::Ret(2),
        ];
        let f = Func {
            params: vec!["a".into(), "b".into()],
            param_tags: vec!["num".into(), "num".into()],
            nregs: 3,
            code,
        };
        assert!(analyze(&f, &[]).is_none());
    }
}
