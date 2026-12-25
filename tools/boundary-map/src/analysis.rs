//! What rust-analyzer adds to a closing in code: the type of the value it is
//! called on, so the end that value crossed, the type it holds and the
//! concerns still open on it; and the doors its function reaches through the
//! calls it makes, or where it reaches none, those the code calling it
//! reaches.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use ra_ap_cfg::{CfgAtom, CfgDiff};
use ra_ap_hir::{
    AsAssocItem, AssocItem, AssocItemContainer, Crate, DisplayTarget, Function, HirDisplay, Impl,
    InFile, Module, ModuleDef, PathResolution, Semantics, Trait,
};
use ra_ap_ide_db::RootDatabase;
use ra_ap_intern::Symbol;
use ra_ap_load_cargo::{LoadCargoConfig, ProcMacroServerChoice, load_workspace_at};
use ra_ap_project_model::{CargoConfig, CargoFeatures, CfgOverrides, RustLibSource};
use ra_ap_syntax::{AstNode, SyntaxNode, ast, ast::HasName};
use ra_ap_vfs::Vfs;

/// The features the crates are read with, beside their defaults: the workers'
/// binaries exist only with `worker`, and api's endorsement only with
/// `sev-snp`.
pub const FEATURES: &[&str] = &[
    "enclavid-api/sev-snp",
    "engine-compiler/worker",
    "engine-executor/worker",
];

/// The crates read as the measured build compiles them, x86_64 Linux, on
/// whatever machine reads them, so every machine writes one map. It is only
/// what rust-analyzer takes to be true of `cfg`: nothing is built for Linux.
fn as_measured() -> CfgOverrides {
    let atom = |key: &str, value: &str| CfgAtom::KeyValue {
        key: Symbol::intern(key),
        value: Symbol::intern(value),
    };
    CfgOverrides {
        global: CfgDiff::new(
            vec![
                atom("target_os", "linux"),
                atom("target_env", "gnu"),
                atom("target_vendor", "unknown"),
                atom("target_arch", "x86_64"),
            ],
            vec![
                atom("target_os", "macos"),
                atom("target_env", ""),
                atom("target_vendor", "apple"),
                atom("target_arch", "aarch64"),
            ],
        ),
        selective: Default::default(),
    }
}

/// How many calls deep a closing's function is followed to a door.
const DEPTH: usize = 8;

/// How many macros deep a body is expanded for the calls it makes.
const MACRO_DEPTH: usize = 3;

/// How many calls up the code calling a closing's function is looked for a
/// door, where the nearer calls reach none.
const CALLER_DEPTH: usize = 3;

/// A closing by where it is: its file, the line its method's name is on, and
/// the method.
pub type Place = (String, usize, String);

pub struct Typed {
    /// The end the value is at: its type's name, and the file of the module
    /// that declares it.
    pub end: (String, String),
    pub holds: Option<String>,
    pub open: Vec<String>,
    /// The doors the closing's function reaches, as `Protocol.method`.
    pub reached: BTreeSet<String>,
    /// Where it reaches none, the doors the code calling it reaches.
    pub by_callers: BTreeSet<String>,
}

struct Reader<'a> {
    sema: Semantics<'a, RootDatabase>,
    db: &'a RootDatabase,
    vfs: &'a Vfs,
    prefix: String,
    doors: &'a HashMap<(String, usize), String>,
    /// Each function looked at: the door it is, or else what it may call.
    calls: HashMap<Function, Node>,
    /// The doors each function reaches within [`DEPTH`] calls.
    reached: HashMap<Function, BTreeSet<String>>,
    /// Every function of each crate looked through for the callers of a
    /// trait's method.
    functions: HashMap<Crate, Vec<Function>>,
}

/// A function in the graph of calls: the door it is, or the functions it may
/// call.
#[derive(Clone)]
enum Node {
    Door(String),
    Calls(Vec<Function>),
}

pub fn analyze(
    root: &Path,
    wanted: &BTreeSet<Place>,
    doors: &HashMap<(String, usize), String>,
) -> Result<BTreeMap<Place, Typed>> {
    let prefix = format!(
        "{}/",
        root.to_str()
            .context("the repository's path is not UTF-8")?
    );
    let cargo_config = CargoConfig {
        sysroot: Some(RustLibSource::Discover),
        features: CargoFeatures::Selected {
            features: FEATURES.iter().map(|f| f.to_string()).collect(),
            no_default_features: false,
        },
        cfg_overrides: as_measured(),
        ..Default::default()
    };
    let load_config = LoadCargoConfig {
        load_out_dirs_from_check: true,
        with_proc_macro_server: ProcMacroServerChoice::Sysroot,
        prefill_caches: false,
        num_worker_threads: std::thread::available_parallelism().map_or(4, |n| n.get()),
        proc_macro_processes: 1,
    };
    let (db, vfs, proc_macro) = load_workspace_at(root, &cargo_config, &load_config, &|msg| {
        eprintln!("  {msg}")
    })?;
    if proc_macro.is_none() {
        bail!("no proc-macro server in the toolchain's sysroot: the macros cannot be expanded");
    }

    let files: BTreeSet<&str> = wanted.iter().map(|(file, _, _)| file.as_str()).collect();
    let mut found = BTreeMap::new();
    ra_ap_hir::attach_db(&db, || {
        let mut reader = Reader {
            sema: Semantics::new(&db),
            db: &db,
            vfs: &vfs,
            prefix,
            doors,
            calls: HashMap::new(),
            reached: HashMap::new(),
            functions: HashMap::new(),
        };
        for (file_id, path) in vfs.iter() {
            let Some(rel) = path
                .as_path()
                .and_then(|p| p.as_str().strip_prefix(reader.prefix.as_str()))
            else {
                continue;
            };
            if !files.contains(rel) {
                continue;
            }
            let Some(module) = reader.sema.file_to_module_def(file_id) else {
                continue;
            };
            let target = module.krate(&db).to_display_target(&db);
            let parsed = reader.sema.parse_guess_edition(file_id);
            let text = parsed.syntax().text().to_string();
            for call in parsed
                .syntax()
                .descendants()
                .filter_map(ast::MethodCallExpr::cast)
            {
                let Some(name) = call.name_ref() else {
                    continue;
                };
                let offset = u32::from(name.syntax().text_range().start()) as usize;
                let line = text[..offset].matches('\n').count() + 1;
                let place = (rel.to_string(), line, name.text().to_string());
                if wanted.contains(&place)
                    && let Some(typed) = reader.typed(&call, target)
                {
                    found.insert(place, typed);
                }
            }
        }
    });

    let missing: Vec<String> = wanted
        .iter()
        .filter(|place| !found.contains_key(*place))
        .map(|(file, line, method)| format!("  {file}:{line}: .{method}"))
        .collect();
    if !missing.is_empty() {
        bail!(
            "rust-analyzer could not type the value {} closing(s) in code are on:\n{}",
            missing.len(),
            missing.join("\n")
        );
    }
    Ok(found)
}

impl Reader<'_> {
    fn typed(&mut self, call: &ast::MethodCallExpr, target: DisplayTarget) -> Option<Typed> {
        let receiver = call.receiver()?;
        let ty = self
            .sema
            .type_of_expr(&receiver)?
            .original
            .strip_references();
        let args: Vec<_> = ty.type_arguments().collect();
        let (held, open, end) = match (ty.as_adt()?.name(self.db).as_str(), args.as_slice()) {
            ("Untrusted" | "Exposed", [t, s, b]) => (t, s, b),
            ("ExposedBuilder", [_, w, s, b]) => (w, s, b),
            _ => return None,
        };
        let end = end.as_adt()?;
        let end = (
            end.name(self.db).as_str().to_string(),
            self.module_file(end.module(self.db))?,
        );
        let holds = held
            .display(self.db, target)
            .to_string()
            .replace(", Global>", ">");
        let open = open.display(self.db, target).to_string();
        let open = open
            .trim_start_matches('(')
            .trim_end_matches(')')
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect();
        let enclosing = call
            .syntax()
            .ancestors()
            .find_map(ast::Fn::cast)
            .and_then(|f| self.sema.to_def(&f));
        let reached = enclosing.map_or_else(BTreeSet::new, |f| self.reach(f));
        let by_callers = match enclosing {
            Some(f) if reached.is_empty() => self.reached_by_callers(f),
            _ => BTreeSet::new(),
        };
        Some(Typed {
            end,
            holds: (!holds.contains("{unknown}")).then_some(holds),
            open,
            reached,
            by_callers,
        })
    }

    fn relative(&self, file: ra_ap_vfs::FileId) -> Option<String> {
        let path = self.vfs.file_path(file);
        Some(
            path.as_path()?
                .as_str()
                .strip_prefix(self.prefix.as_str())?
                .to_string(),
        )
    }

    fn module_file(&self, module: Module) -> Option<String> {
        let file = module
            .definition_source_file_id(self.db)
            .original_file(self.db)
            .file_id(self.db);
        self.relative(file)
    }

    /// Where a function is defined: its file from the repository's root, and
    /// the line of its name.
    fn place(&self, func: Function) -> Option<(String, usize)> {
        let src = self.sema.source(func)?;
        let name = src.value.name()?;
        let (range, _) =
            InFile::new(src.file_id, name.syntax()).original_file_range_opt(self.db)?;
        let file_id = range.file_id.file_id(self.db);
        let text = self
            .sema
            .parse_guess_edition(file_id)
            .syntax()
            .text()
            .to_string();
        let offset = u32::from(range.range.start()) as usize;
        let line = text[..offset.min(text.len())].matches('\n').count() + 1;
        Some((self.relative(file_id)?, line))
    }

    /// A function as the graph of calls holds it, looked at once: the door it
    /// is, or what it may call, where it is in the workspace's own crates.
    fn node(&mut self, func: Function) -> Node {
        if let Some(node) = self.calls.get(&func) {
            return node.clone();
        }
        let node = match self.place(func).and_then(|at| self.doors.get(&at)) {
            Some(door) => Node::Door(door.clone()),
            None if self
                .module_file(func.module(self.db))
                .is_some_and(|file| file.starts_with("crates/")) =>
            {
                Node::Calls(
                    self.sema
                        .source(func)
                        .and_then(|src| src.value.body())
                        .map(|body| self.callees(body.syntax(), MACRO_DEPTH))
                        .unwrap_or_default(),
                )
            }
            None => Node::Calls(Vec::new()),
        };
        self.calls.insert(func, node.clone());
        node
    }

    /// The doors a function reaches, itself or through what it calls, within
    /// [`DEPTH`] calls: each function at the fewest calls it is reached by, so
    /// what one finds does not hang on what was looked at before.
    fn reach(&mut self, func: Function) -> BTreeSet<String> {
        if let Some(done) = self.reached.get(&func) {
            return done.clone();
        }
        let mut found = BTreeSet::new();
        let mut seen = HashSet::from([func]);
        let mut level = vec![func];
        for depth in 0..=DEPTH {
            let mut next = Vec::new();
            for f in level {
                match self.node(f) {
                    Node::Door(door) => {
                        found.insert(door);
                    }
                    Node::Calls(callees) if depth < DEPTH => {
                        next.extend(callees.into_iter().filter(|c| seen.insert(*c)));
                    }
                    Node::Calls(_) => {}
                }
            }
            level = next;
        }
        self.reached.insert(func, found.clone());
        found
    }

    /// Every function a body may call: what each call resolves to, every
    /// implementation in the workspace of a trait method it resolves to (a
    /// generic or a `dyn` receiver), and what the macros in it expand to.
    fn callees(&self, body: &SyntaxNode, macro_depth: usize) -> Vec<Function> {
        let mut out = Vec::new();
        for node in body.descendants() {
            if let Some(mc) = ast::MacroCall::cast(node.clone()) {
                if macro_depth > 0
                    && let Some(expanded) = self.sema.expand_macro_call(&mc)
                {
                    out.extend(self.callees(&expanded.value, macro_depth - 1));
                }
                continue;
            }
            let callee = if let Some(m) = ast::MethodCallExpr::cast(node.clone()) {
                self.sema.resolve_method_call(&m)
            } else if let Some(c) = ast::CallExpr::cast(node.clone()) {
                match c.expr() {
                    Some(ast::Expr::PathExpr(p)) => {
                        p.path()
                            .and_then(|path| match self.sema.resolve_path(&path) {
                                Some(PathResolution::Def(ModuleDef::Function(f))) => Some(f),
                                _ => None,
                            })
                    }
                    _ => None,
                }
            } else {
                None
            };
            let Some(f) = callee else { continue };
            out.push(f);
            if let Some(assoc) = f.as_assoc_item(self.db)
                && let AssocItemContainer::Trait(t) = assoc.container(self.db)
                && self.in_workspace(t)
            {
                for imp in Impl::all_for_trait(self.db, t) {
                    for item in imp.items(self.db) {
                        if let AssocItem::Function(g) = item
                            && g.name(self.db) == f.name(self.db)
                        {
                            out.push(g);
                        }
                    }
                }
            }
        }
        out
    }

    /// Whether a trait is defined in the workspace's own crates: only their
    /// implementations are followed, so a call of `From::from` is not fanned
    /// out to every implementation in the dependencies.
    fn in_workspace(&self, t: Trait) -> bool {
        let Some(src) = self.sema.source(t) else {
            return false;
        };
        InFile::new(src.file_id, src.value.syntax())
            .original_file_range_opt(self.db)
            .and_then(|(range, _)| self.relative(range.file_id.file_id(self.db)))
            .is_some_and(|file| file.starts_with("crates/"))
    }

    /// The doors the code calling `func` reaches: its callers', or where none
    /// of them reaches one, their callers', up to [`CALLER_DEPTH`] calls up.
    fn reached_by_callers(&mut self, func: Function) -> BTreeSet<String> {
        let mut seen = HashSet::from([func]);
        let mut level = vec![func];
        for _ in 0..CALLER_DEPTH {
            let mut next = Vec::new();
            for f in &level {
                for c in self.callers(*f) {
                    if seen.insert(c) {
                        next.push(c);
                    }
                }
            }
            let mut found = BTreeSet::new();
            for c in &next {
                found.extend(self.reach(*c));
            }
            if !found.is_empty() || next.is_empty() {
                return found;
            }
            level = next;
        }
        BTreeSet::new()
    }

    /// The functions that call `func`, by where they refer to it. The
    /// implementation of a workspace trait's method is also called by generic
    /// code through the trait's method, which a macro may write where no
    /// reference to it can be found: so its callers are also those that refer
    /// to the trait's method, and the functions of the trait's own crate whose
    /// calls reach it.
    fn callers(&mut self, func: Function) -> Vec<Function> {
        use ra_ap_ide_db::defs::Definition;
        use ra_ap_ide_db::search::FileReferenceNode;
        let mut called = vec![func];
        let mut out = Vec::new();
        if let Some(assoc) = func.as_assoc_item(self.db)
            && let AssocItemContainer::Impl(imp) = assoc.container(self.db)
            && let Some(t) = imp.trait_(self.db)
            && self.in_workspace(t)
        {
            for item in t.items(self.db) {
                if let AssocItem::Function(g) = item
                    && g.name(self.db) == func.name(self.db)
                {
                    called.push(g);
                }
            }
            for g in self.functions_of(t.module(self.db).krate(self.db)) {
                if g != func
                    && !out.contains(&g)
                    && matches!(self.node(g), Node::Calls(callees) if callees.contains(&func))
                {
                    out.push(g);
                }
            }
        }
        for target in called {
            let usages = Definition::Function(target).usages(&self.sema).all();
            for refs in usages.references.values() {
                for r in refs {
                    let node = match &r.name {
                        FileReferenceNode::NameRef(n) => n.syntax().clone(),
                        FileReferenceNode::Name(n) => n.syntax().clone(),
                        _ => continue,
                    };
                    if let Some(f) = node
                        .ancestors()
                        .find_map(ast::Fn::cast)
                        .and_then(|f| self.sema.to_def(&f))
                        && f != func
                        && !out.contains(&f)
                    {
                        out.push(f);
                    }
                }
            }
        }
        out
    }

    /// Every function a crate defines, those its macros write among them.
    fn functions_of(&mut self, krate: Crate) -> Vec<Function> {
        if let Some(done) = self.functions.get(&krate) {
            return done.clone();
        }
        let methods = |items: Vec<AssocItem>| {
            items.into_iter().filter_map(|item| match item {
                AssocItem::Function(f) => Some(f),
                _ => None,
            })
        };
        let mut out = Vec::new();
        let mut modules = vec![krate.root_module(self.db)];
        while let Some(module) = modules.pop() {
            modules.extend(module.children(self.db));
            for def in module.declarations(self.db) {
                match def {
                    ModuleDef::Function(f) => out.push(f),
                    ModuleDef::Trait(t) => out.extend(methods(t.items(self.db))),
                    _ => {}
                }
            }
            for imp in module.impl_defs(self.db) {
                out.extend(methods(imp.items(self.db)));
            }
        }
        self.functions.insert(krate, out.clone());
        out
    }
}
