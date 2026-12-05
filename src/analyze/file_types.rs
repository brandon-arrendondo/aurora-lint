// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! What the file under analysis sees of the project's types, for the
//! analyses that are handed only a node and its text.
//!
//! Constant evaluation ([`const_eval`]) is asked about an expression by many
//! callers, none of which hands it the project. So the per-file analysis
//! (`build_file_analysis`) records here, on its thread, the types the file
//! sees ([`VisibleTypes`]), the include closure of its translation unit and
//! the project's per-file tables of every definition of a typedef and of a
//! record's members, before any value range is computed or rule run; it is
//! forgotten when the file's analysis is dropped. A reader asks for them with
//! the text it was given, and gets nothing for any other text: a different
//! file, or a fixture with no project.
//!
//! The project-wide tables keep one definition of each name, the last one
//! read anywhere. What is read here is read from the definitions the
//! translation unit can see in some configuration: the file's own, those of
//! the files it includes, and those of every scanned header an `#include`
//! that resolved to no file may name, together
//! ([`arms_in_every_reach`]; ADR-0006: a definition in a file it never
//! includes is none of its). It is read only where every one of them agrees
//! (ADR-0010 Decision 1): a typedef, a `typedef struct tag alias;` or a
//! record member defined two ways, in two `#if` arms or two headers the
//! file may include, gives no type. A header the scan never read is no
//! definition at all, so where the other arm's header is absent from the
//! scan the arm seen is all there is to read. Under a computed `#include`,
//! which may name any header, a definition must also come from the file or
//! a header it surely includes.
//!
//! [`const_eval`]: crate::analyze::const_eval

use crate::analyze::context::{
    arms_in_every_reach, layout_files_in_reach, record_member_arms_in_reach, ArmsInReach,
    IncludeClosure, ProjectContext, RecordLayoutsOfFile, RecordMemberArmsOfFile, VisibleTypes,
};
use crate::analyze::prescan;
use crate::analyze::source_identity::SourceIdentity;
use crate::utility::cert_c::absolute_value::IntegerValues;
use crate::utility::cert_c::ast_utils::get_node_text;
use crate::utility::cert_c::data_model::{IntFacts, Rank};
use crate::utility::cert_c::expr_type::{self, CType, MemberTypes, TypeEnv};
use crate::utility::cert_c::node_children::NodeChildren;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use tree_sitter::Node;

/// The types one file sees, as [`enter`] recorded them.
pub struct FileTypes {
    of: SourceIdentity,
    /// The typedefs the file sees whose every definition it can reach
    /// agrees, at file scope only: a name some block of the file also
    /// defines is left out, since the tables cannot say which definition an
    /// occurrence sees. Built on first use.
    typedefs: OnceCell<HashMap<String, String>>,
    /// The typedef names the file sees.
    visible_typedefs: Arc<HashMap<String, String>>,
    /// Every name a `typedef` in a block of the file declares.
    in_blocks: HashSet<String>,
    /// The project's record table, which [`Self::env`] hands on only so a
    /// bare name reads as a record: every member is typed by
    /// [`FileTypes::member_type`].
    fields: Arc<HashMap<String, HashMap<String, String>>>,
    /// Always empty: see `fields`.
    no_shapes: HashMap<String, HashMap<String, String>>,
    /// The `typedef struct tag alias;` aliases whose every definition the
    /// file can see names one tag, to it. Built on first use.
    struct_aliases: OnceCell<HashMap<String, String>>,
    /// The alias names the file sees.
    visible_aliases: Arc<HashMap<String, String>>,
    own_alias_arms: HashMap<String, Vec<String>>,
    struct_alias_arms_by_file: Arc<HashMap<String, HashMap<String, Vec<String>>>>,
    /// The file's own typedef and record definitions, which count whether
    /// or not the prescan read the file.
    own_typedef_arms: HashMap<String, Vec<String>>,
    own_record_arms: prescan::RecordMemberArms,
    /// The file's real path and what its translation unit includes, which
    /// decide whose definitions it sees ([`typedef_arms_in_reach`],
    /// [`record_member_arms_in_reach`]).
    file: String,
    closure: Option<IncludeClosure>,
    typedef_arms_by_file: Arc<HashMap<String, HashMap<String, Vec<String>>>>,
    record_member_arms_by_file: Arc<HashMap<String, RecordMemberArmsOfFile>>,
    record_layouts_by_file: Arc<HashMap<String, RecordLayoutsOfFile>>,
    /// The files of `record_layouts_by_file` in reach
    /// ([`layout_files_in_reach`]). Built on first use.
    layout_files: OnceCell<Vec<(String, bool)>>,
    /// Every `#define` name of the scanned files and headers
    /// (`ProjectContext::defined_macro_names`).
    macro_names: Arc<HashSet<String>>,
    /// The target's integer data model, by the settings.
    pub facts: IntFacts,
}

thread_local! {
    /// The types of the file whose analysis this thread is running.
    static CURRENT: RefCell<Option<Rc<FileTypes>>> = const { RefCell::new(None) };
}

/// Record what the file at `path`, whose text is `source` and tree `root`,
/// sees: `visible`, with `context`'s tables of every definition per file and
/// the include closure of its translation unit. Replaces whatever was
/// recorded for another file on this thread.
pub fn enter(
    context: &ProjectContext,
    visible: &VisibleTypes,
    path: &Path,
    root: &Node,
    source: &str,
) {
    let mut own_typedef_arms = HashMap::new();
    prescan::collect_typedef_arms(root, source, &mut own_typedef_arms);
    let mut own_record_arms = prescan::RecordMemberArms::new();
    prescan::collect_record_member_arms(root, source, &mut own_record_arms);
    let mut own_alias_arms = HashMap::new();
    prescan::collect_struct_alias_arms(root, source, &mut own_alias_arms);
    let layers: [&HashMap<String, Vec<String>>; 2] = [
        &context.include_edges,
        &context.include_edges_beyond_search_path,
    ];
    let types = FileTypes {
        of: SourceIdentity::of(source),
        typedefs: OnceCell::new(),
        visible_typedefs: Arc::clone(&visible.typedef_types),
        in_blocks: block_typedef_names(root, source),
        fields: Arc::clone(&visible.struct_field_types),
        no_shapes: HashMap::new(),
        struct_aliases: OnceCell::new(),
        visible_aliases: Arc::clone(&visible.struct_typedef_aliases),
        own_alias_arms,
        struct_alias_arms_by_file: Arc::clone(&context.struct_alias_arms_by_file),
        own_typedef_arms,
        own_record_arms,
        file: crate::analyze::compile_commands::real_path(path),
        closure: IncludeClosure::of_translation_unit(&layers, path),
        typedef_arms_by_file: Arc::clone(&context.typedef_arms_by_file),
        record_member_arms_by_file: Arc::clone(&context.record_member_arms_by_file),
        record_layouts_by_file: Arc::clone(&context.record_layouts_by_file),
        layout_files: OnceCell::new(),
        macro_names: Arc::clone(&context.defined_macro_names),
        facts: context.settings.facts,
    };
    CURRENT.with(|current| *current.borrow_mut() = Some(Rc::new(types)));
}

/// Forget what [`enter`] recorded on this thread.
pub fn forget() {
    CURRENT.with(|current| *current.borrow_mut() = None);
}

/// The types recorded for `source` on this thread, if its file's analysis
/// recorded them.
pub fn of(source: &str) -> Option<Rc<FileTypes>> {
    CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .filter(|t| t.of.is(source))
            .cloned()
    })
}

/// Every name a `typedef` inside a block of `root` declares.
fn block_typedef_names(root: &Node, source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut stack = vec![(*root, false)];
    while let Some((node, in_block)) = stack.pop() {
        if in_block && node.kind() == "type_definition" {
            let mut cursor = node.walk();
            names.extend(
                node.children_by_field_name("declarator", &mut cursor)
                    .map(|d| declared_name(&d, source)),
            );
            continue;
        }
        let in_block = in_block || node.kind() == "compound_statement";
        stack.extend(node.child_nodes().map(|child| (child, in_block)));
    }
    names
}

/// The name a typedef declarator declares, through pointer, array and
/// function declarators.
fn declared_name(declarator: &Node, source: &str) -> String {
    let mut node = *declarator;
    while let Some(inner) = node.child_by_field_name("declarator") {
        node = inner;
    }
    get_node_text(&node, source).to_string()
}

impl FileTypes {
    /// An environment over these types, the typedefs whose definitions
    /// agree among them, and the members whose every definition the file
    /// can see agrees ([`FileTypes::member_type`]): the project's record
    /// table holds whichever definition of a record the prescan read last,
    /// in any file (ADR-0006), and types no member here.
    pub fn env(&self) -> TypeEnv<'_> {
        TypeEnv::new(
            self.typedefs.get_or_init(|| self.agreeing_typedefs()),
            &self.fields,
            &self.no_shapes,
            self.struct_aliases.get_or_init(|| self.agreeing_aliases()),
            self.facts,
        )
        .with_member_types(self)
    }

    /// The definitions of a name the file can see: its own, `own`, and those
    /// `reach` admits in the files its translation unit includes or may
    /// include. Empty when there are none, or when the only ones are in
    /// headers a computed `#include` may name, any of which the unit is not
    /// known to include.
    fn seen(&self, own: Option<&Vec<String>>, reach: Option<ArmsInReach>) -> Vec<String> {
        let reach = reach.unwrap_or_default();
        let computed = self.closure.as_ref().is_some_and(|c| c.any);
        if computed && own.is_none() && !reach.surely_included {
            return Vec::new();
        }
        let mut arms: Vec<String> = own.cloned().unwrap_or_default();
        arms.extend(reach.arms);
        arms.sort();
        arms.dedup();
        arms
    }

    /// The aliases the file sees whose every definition it can see names
    /// one tag, to that tag: an alias a header it never includes gives
    /// another tag does not retarget it (ADR-0006), and one that names two
    /// tags in two arms names neither (ADR-0010 Decision 1).
    fn agreeing_aliases(&self) -> HashMap<String, String> {
        self.visible_aliases
            .keys()
            .chain(self.own_alias_arms.keys())
            .filter_map(|alias| {
                let tags = self.seen(
                    self.own_alias_arms.get(alias),
                    arms_in_every_reach(
                        &self.struct_alias_arms_by_file,
                        &self.file,
                        self.closure.as_ref(),
                        alias,
                    ),
                );
                match tags.as_slice() {
                    [tag] => Some((alias.clone(), tag.clone())),
                    _ => None,
                }
            })
            .collect()
    }

    /// Every definition of the typedef `name` the file can see in some
    /// configuration ([`Self::seen`]).
    fn typedef_arms(&self, name: &str) -> Vec<String> {
        self.seen(
            self.own_typedef_arms.get(name),
            arms_in_every_reach(
                &self.typedef_arms_by_file,
                &self.file,
                self.closure.as_ref(),
                name,
            ),
        )
    }

    /// The layout of the structure `key` (`struct tag` or a typedef name)
    /// as the headers the file's translation unit can see in some
    /// configuration ([`layout_files_in_reach`]), every definition merged
    /// (ADR-0010 Decision 1). Under a computed `#include`, which may name
    /// any header, one definition must be in a header the unit surely
    /// includes. `None` when no header in reach defines it.
    pub fn structure_in_reach(
        &self,
        key: &str,
    ) -> Option<crate::analyze::init_state::StructureLayout> {
        let files = self.layout_files.get_or_init(|| {
            layout_files_in_reach(
                &self.record_layouts_by_file,
                &self.file,
                self.closure.as_ref(),
            )
        });
        let mut found: Option<crate::analyze::init_state::StructureLayout> = None;
        let mut surely_included = false;
        for (f, surely) in files {
            let Some(layout) = self.record_layouts_by_file.get(f).and_then(|l| l.get(key)) else {
                continue;
            };
            surely_included |= *surely;
            found.get_or_insert_with(Default::default).merge(layout);
        }
        let computed = self.closure.as_ref().is_some_and(|c| c.any);
        found.filter(|_| surely_included || !computed)
    }

    /// The tag `typedef struct tag alias;` gives `alias`, when every
    /// definition of it the file can see names that one tag.
    pub fn struct_alias(&self, alias: &str) -> Option<String> {
        self.struct_aliases
            .get_or_init(|| self.agreeing_aliases())
            .get(alias)
            .cloned()
    }

    /// Whether some scanned file or header `#define`s `name`.
    pub fn names_macro(&self, name: &str) -> bool {
        self.macro_names.contains(name)
    }

    /// Whether `name` is a typedef the file sees, no block redefines, and
    /// every definition of which it can reach makes a scalar: no array,
    /// pointer, function, structure, union or enumeration.
    pub fn names_scalar(&self, name: &str) -> bool {
        self.typedefs
            .get_or_init(|| self.agreeing_typedefs())
            .get(name)
            .is_some_and(|spelling| !spelling.is_empty())
    }

    /// The typedefs the file sees that no block redefines and whose every
    /// definition it can reach agrees, qualifiers aside, each to that
    /// definition: a typedef only a file the unit never includes defines is
    /// none here, whatever the project-wide table kept (ADR-0006).
    fn agreeing_typedefs(&self) -> HashMap<String, String> {
        self.visible_typedefs
            .keys()
            .chain(self.own_typedef_arms.keys())
            .filter(|name| !self.in_blocks.contains(name.as_str()))
            .filter_map(|name| {
                let arms = self.typedef_arms(name);
                let mut unqualified: Vec<&str> =
                    arms.iter().map(|a| prescan::unqualified_arm(a)).collect();
                unqualified.sort_unstable();
                unqualified.dedup();
                match unqualified.as_slice() {
                    [one] if !one.is_empty() => Some((name.clone(), arms[0].clone())),
                    _ => None,
                }
            })
            .collect()
    }

    /// The least and greatest values the member a `field_expression` reads
    /// can hold on every target the data model allows, from the type its
    /// record declares it with. `None` unless every record on the way is
    /// one whose every definition the file can see declares the member the
    /// same way ([`FileTypes::member_type`]), and the type is an integer type narrower
    /// than `int` on every target the data model allows: an 8-bit type
    /// under ISO C, also a 16-bit one where `int` is 32 bits. That is the
    /// data model's answer, not the names `const_eval`'s bound of a member
    /// the file itself defines reads (`uint16_t` there under every model).
    pub fn member_bounds(&self, field_expression: &Node, source: &str) -> Option<(i128, i128)> {
        let ty = self.type_of(field_expression, source)?;
        let values = IntegerValues::of(&ty, self.facts)?;
        // Only a type narrower than `int`, whose every value promotes to
        // `int` on every target. A member's full `int` or wider range is
        // only its type's, and the range rules compare a computed range
        // with the width a result is stored in, not the one the arithmetic
        // is done in: `p->length + 1` would fit in 64 bits and read as safe,
        // though an `int` overflows at `INT_MAX`. A product of narrow
        // members can still exceed `int` (`p->w * p->w` with a 16-bit `w`);
        // the size checks test each operation in its own type for that
        // (`const_eval::operations_stay_in_their_types`).
        let int = IntegerValues::signed_of_rank(Rank::Int, self.facts);
        if values.width.max.is_none_or(|bits| bits >= int.width.min) {
            return None;
        }
        values.bounds()
    }

    /// The type of `expr` as the file sees it, by `expr_type` over
    /// [`Self::env`]. `None` when not known.
    pub fn type_of(&self, expr: &Node, source: &str) -> Option<CType> {
        expr_type::expr_type(expr, source, &self.env())
    }

    /// How every definition of the record `record` the file can see
    /// declares `field`, when they all declare it alike and `record` is no
    /// typedef name defined two ways: the file's own definitions and those of
    /// the files its translation unit includes. A definition in a file the
    /// unit never includes is not one of them (ADR-0006). `None` otherwise,
    /// and `None` for a name that is also an alias for another tag the file
    /// sees: in `R *p` beside `typedef struct other R;` and a `struct R`,
    /// `R` is `struct other`, though the record table, keyed by tag and
    /// typedef name alike, reads it as the tag.
    fn declared_alike(&self, record: &str, field: &str) -> Option<String> {
        // Refuting reads every definition in reach, a computed include's
        // headers included: an alias only the header `#include CFG` names
        // may be the only configuration that compiles.
        let raw = |own: Option<&Vec<String>>, reach: Option<ArmsInReach>| -> Vec<String> {
            let mut arms: Vec<String> = own.cloned().unwrap_or_default();
            arms.extend(reach.unwrap_or_default().arms);
            arms
        };
        let aliases = raw(
            self.own_alias_arms.get(record),
            arms_in_every_reach(
                &self.struct_alias_arms_by_file,
                &self.file,
                self.closure.as_ref(),
                record,
            ),
        );
        if aliases.iter().any(|tag| tag != record) {
            return None;
        }
        let typedefs = raw(
            self.own_typedef_arms.get(record),
            arms_in_every_reach(
                &self.typedef_arms_by_file,
                &self.file,
                self.closure.as_ref(),
                record,
            ),
        );
        // A typedef of the name other than `typedef struct record record;`
        // may name another record, or a pointer or an array of one
        // (`typedef struct other *R;` beside a `struct R`), which the
        // record table, keyed by tag and typedef name alike, reads as the
        // tag. The prescan keeps no target for such a typedef, so any one
        // refuses, a typedef of an anonymous structure included.
        // So does one defined two ways, whatever an alias says.
        let mut distinct: Vec<&str> = typedefs.iter().map(String::as_str).collect();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() > 1 || (!typedefs.is_empty() && aliases.is_empty()) {
            return None;
        }
        let own = self
            .own_record_arms
            .get(record)
            .map(|members| members.get(field).cloned().unwrap_or_default());
        let arms = self.seen(
            own.as_ref(),
            record_member_arms_in_reach(
                &self.record_member_arms_by_file,
                &self.file,
                self.closure.as_ref(),
                record,
                field,
            ),
        );
        match arms.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        }
    }
}

impl MemberTypes for FileTypes {
    /// The type of the member `field_expression` reads, with every member
    /// access on the way checked: the record it is read from must be one
    /// whose every definition the file can see declares that member alike
    /// (`FileTypes::declared_alike`), read by the operator its type admits
    /// (`.` a record, `->` a pointer to one or an array of them), and the
    /// member is typed from that declaration. A bit-field, or a member
    /// declared differently in the arms of one body (`?`), is not typed.
    fn member_type(&self, field_expression: &Node, source: &str, env: &TypeEnv) -> Option<CType> {
        let base = expr_type::expr_type(
            &field_expression.child_by_field_name("argument")?,
            source,
            env,
        )?;
        // `.` reads a record and `->` a pointer to one or an array of them,
        // so two arms giving one name as a record and as a pointer
        // (`typedef struct R R;` and `typedef struct other *R;`) never type
        // the same access: `p->len` on an `R p` compiles only where `R` is
        // the pointer, and is not read as `struct R`'s member.
        let arrow =
            get_node_text(&field_expression.child_by_field_name("operator")?, source) == "->";
        let record = match (base, arrow) {
            (CType::Record(record), false) => record,
            (CType::Pointer(Some(to)) | CType::Array(Some(to)), true) => match *to {
                CType::Record(record) => record,
                _ => return None,
            },
            _ => return None,
        }?;
        let field = get_node_text(&field_expression.child_by_field_name("field")?, source);
        let declared = self.declared_alike(&record, field)?;
        let (spelling, shape) = declared.split_once('\u{1f}')?;
        if shape == "?" || shape.starts_with(':') {
            return None;
        }
        let base = expr_type::classify_spelling(&spelling.replace('*', " "), env);
        expr_type::apply_shape(base, shape)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::prescan::{collect_record_member_arms, member_arm, RecordMemberArms};

    fn parse(code: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&crate::parser::c_language()).unwrap();
        parser.parse(code, None).unwrap()
    }

    /// The types `main.c` sees in a project of `files`, as a scan records
    /// them, and its text.
    fn entered(files: &[(&str, &str)]) -> (Rc<FileTypes>, String) {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        for (name, text) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            paths.push(path);
        }
        let sources: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        let mut context = prescan::prescan_files(paths, None, IntFacts::ISO).unwrap();
        // As a scan does after the prescan: which headers each file reaches.
        prescan::resolve_includes(
            &sources,
            &[],
            &[],
            &[dir.path().to_string_lossy().to_string()],
            &mut context,
            None,
            IntFacts::ISO,
            &crate::analyze::include_names::HeaderLookup::default(),
        )
        .unwrap();
        Arc::make_mut(&mut context.settings).facts = IntFacts::ISO;
        let main = dir.path().join("main.c");
        let source = std::fs::read_to_string(&main).unwrap();
        let tree = parse(&source);
        let visible = VisibleTypes::for_file(&context, &main, &tree.root_node(), &source);
        enter(&context, &visible, &main, &tree.root_node(), &source);
        (of(&source).unwrap(), source)
    }

    fn member_bounds_of(files: &[(&str, &str)], access: &str) -> Option<(i128, i128)> {
        let (types, source) = entered(files);
        let tree = parse(&source);
        let at = source.find(access).unwrap();
        let node = tree
            .root_node()
            .descendant_for_byte_range(at, at + access.len())
            .unwrap();
        assert_eq!(node.kind(), "field_expression", "{access}");
        types.member_bounds(&node, &source)
    }

    #[test]
    fn every_declaration_of_a_member_is_kept_with_its_record_and_typedef_names() {
        let code = "struct a { int x;\n#ifdef A\nlong y;\n#else\nint y;\n#endif\n\
                    union { short u; }; };\n\
                    typedef struct { unsigned char z; } T;\n\
                    void f(void) { struct a { char x; } local; }\n";
        let tree = parse(code);
        let mut arms = RecordMemberArms::new();
        collect_record_member_arms(&tree.root_node(), code, &mut arms);
        assert_eq!(
            arms["a"]["x"],
            [member_arm("char", ""), member_arm("int", "")]
        );
        assert_eq!(arms["a"]["y"].len(), 2);
        assert_eq!(arms["a"]["u"], [member_arm("short", "")]);
        assert_eq!(arms["T"]["z"], [member_arm("unsigned char", "")]);
    }

    #[test]
    fn a_header_member_is_bounded_where_every_definition_agrees() {
        let user = "#include \"rec.h\"\nint f(struct rec *p) { return p->len; }\n";
        let bounds =
            |header: &str| member_bounds_of(&[("rec.h", header), ("main.c", user)], "p->len");
        assert_eq!(
            bounds("#include <stdint.h>\nstruct rec { uint8_t len; };\n"),
            Some((0, 255))
        );
        // ISO C allows a 16-bit `int`, which a 16-bit member is not
        // narrower than.
        assert_eq!(
            bounds("#include <stdint.h>\nstruct rec { int16_t len; };\n"),
            None
        );
        assert_eq!(
            bounds("#include <stdint.h>\nstruct rec { uint16_t len; };\n"),
            None
        );
        assert_eq!(
            bounds("#include <stdint.h>\ntypedef int8_t s8;\nstruct rec { s8 len; };\n"),
            Some((-128, 127))
        );
        // ISO C fixes no widest width for a `signed char` (CHAR_BIT).
        assert_eq!(
            bounds("typedef signed char s8;\nstruct rec { s8 len; };\n"),
            None
        );
        // An `int` member is no narrower than the arithmetic it is in.
        assert_eq!(bounds("struct rec { int len; };\n"), None);
        assert_eq!(
            bounds("#include <stdint.h>\nstruct rec { uint32_t len; };\n"),
            None
        );
        assert_eq!(
            bounds("#include <stdint.h>\nstruct rec { uint8_t *len; };\n"),
            None
        );
        assert_eq!(
            bounds(
                "#include <stdint.h>\n#ifdef A\nstruct rec { uint8_t len; };\n\
                 #else\nstruct rec { int8_t len; };\n#endif\n"
            ),
            None
        );
        assert_eq!(
            bounds(
                "#include <stdint.h>\n#ifdef A\ntypedef int8_t s8;\n#else\ntypedef int16_t s8;\n\
                 #endif\nstruct rec { s8 len; };\n"
            ),
            None
        );
    }

    #[test]
    fn a_definition_the_translation_unit_never_includes_is_not_read() {
        let user = "int f(struct rec *p) { return p->len; }\n";
        let elsewhere = "#include <stdint.h>\nstruct rec { uint8_t len; };\n";
        // A `.c` file the unit cannot include, behind an unresolved header.
        let unresolved = format!("#include \"missing.h\"\n{user}");
        assert_eq!(
            member_bounds_of(&[("other.c", elsewhere), ("main.c", &unresolved)], "p->len"),
            None
        );
        // A header nothing includes.
        assert_eq!(
            member_bounds_of(&[("unrelated.h", elsewhere), ("main.c", user)], "p->len"),
            None
        );
        // The same header, included.
        let included = format!("#include \"rec.h\"\n{user}");
        assert_eq!(
            member_bounds_of(&[("rec.h", elsewhere), ("main.c", &included)], "p->len"),
            Some((0, 255))
        );
    }

    #[test]
    fn only_the_definitions_the_unit_includes_must_agree() {
        let user = "#include \"a.h\"\nint f(struct rec *p) { return p->len; }\n";
        let files = [
            ("a.h", "#include <stdint.h>\nstruct rec { uint8_t len; };\n"),
            ("b.h", "struct rec { int len; };\n"),
            ("main.c", user),
        ];
        assert_eq!(member_bounds_of(&files, "p->len"), Some((0, 255)));
        let typedefs = [
            (
                "t1.h",
                "#include <stdint.h>\ntypedef uint8_t u8;\nstruct rec { u8 len; };\n",
            ),
            ("t2.h", "typedef int u8;\n"),
            (
                "main.c",
                "#include \"t1.h\"\nint f(struct rec *p) { return p->len; }\n",
            ),
        ];
        assert_eq!(member_bounds_of(&typedefs, "p->len"), Some((0, 255)));
    }

    #[test]
    fn an_alias_a_never_included_header_retargets_is_read_as_the_unit_s() {
        let header = "#include <stdint.h>\ntypedef struct a T;\nstruct a { int len; };\n\
                      struct b { uint8_t len; };\n";
        let user = "#include \"t.h\"\nint g(T *p) { return p->len; }\n";
        let files = [
            ("t.h", header),
            ("zz_unrelated.h", "typedef struct b T;\n"),
            ("main.c", user),
        ];
        assert_eq!(member_bounds_of(&files, "p->len"), None);
        // An alias that names two tags in two arms names neither.
        let per_arm = "#include <stdint.h>\nstruct a { uint8_t len; };\n\
                       struct b { int len; };\n#ifdef X\ntypedef struct a T;\n\
                       #else\ntypedef struct b T;\n#endif\n";
        assert_eq!(
            member_bounds_of(&[("t.h", per_arm), ("main.c", user)], "p->len"),
            None
        );
        let narrow = "#include <stdint.h>\ntypedef struct a T;\nstruct a { uint8_t len; };\n";
        assert_eq!(
            member_bounds_of(&[("t.h", narrow), ("main.c", user)], "p->len"),
            Some((0, 255))
        );
    }

    #[test]
    fn a_header_only_the_other_arm_may_include_is_read_too() {
        let user = "#ifdef X\n#include \"narrow.h\"\n#else\n#include \"wide.h\"\n#endif\n\
                    int g(struct rec *p) { return p->len; }\n";
        let narrow = "#include <stdint.h>\nstruct rec { uint8_t len; };\n";
        // `wide.h` is not where the include looks, but the scan read one.
        let files = [
            ("narrow.h", narrow),
            ("sub/wide.h", "struct rec { int len; };\n"),
            ("main.c", user),
        ];
        assert_eq!(member_bounds_of(&files, "p->len"), None);
        let typedefs = [
            ("t8.h", "#include <stdint.h>\ntypedef uint8_t u_t;\n"),
            ("sub/t32.h", "typedef int u_t;\n"),
            (
                "main.c",
                "#ifdef X\n#include \"t8.h\"\n#else\n#include \"t32.h\"\n#endif\n\
                 struct rec { u_t len; };\nint g(struct rec *p) { return p->len; }\n",
            ),
        ];
        assert_eq!(member_bounds_of(&typedefs, "p->len"), None);
        // With the other arm's header absent from the scan, the arm seen is
        // all there is to read.
        assert_eq!(
            member_bounds_of(&[("narrow.h", narrow), ("main.c", user)], "p->len"),
            Some((0, 255))
        );
    }

    #[test]
    fn a_computed_include_makes_no_unincluded_definition_the_only_one() {
        let user = "#define H \"cfg.h\"\n#include H\nint g(struct rec *p) { return p->len; }\n";
        let narrow = "#include <stdint.h>\nstruct rec { uint8_t len; };\n";
        assert_eq!(
            member_bounds_of(&[("zz.h", narrow), ("main.c", user)], "p->len"),
            None
        );
        assert_eq!(
            member_bounds_of(&[("other.c", narrow), ("main.c", user)], "p->len"),
            None
        );
    }

    #[test]
    fn two_included_definitions_that_disagree_give_no_bound() {
        let files = [
            ("a.h", "#include <stdint.h>\nstruct rec { uint8_t len; };\n"),
            (
                "b.h",
                "#include <stdint.h>\nstruct rec { uint32_t len; };\n",
            ),
            (
                "main.c",
                "#include \"a.h\"\n#include \"b.h\"\nint f(struct rec *p) { return p->len; }\n",
            ),
        ];
        assert_eq!(member_bounds_of(&files, "p->len"), None);
    }

    #[test]
    fn every_record_on_the_way_must_agree() {
        let header = "#include <stdint.h>\nstruct in { uint8_t len; };\n\
                      #ifdef A\nstruct out { struct in i; };\n\
                      #else\nstruct out { struct in *i; };\n#endif\n\
                      struct one { struct in i; };\n";
        let user = "#include \"rec.h\"\n\
                    int f(struct out *o, struct one *n) { return o->i.len + n->i.len; }\n";
        let files = [("rec.h", header), ("main.c", user)];
        assert_eq!(member_bounds_of(&files, "o->i.len"), None);
        assert_eq!(member_bounds_of(&files, "n->i.len"), Some((0, 255)));
    }

    #[test]
    fn a_typedef_some_block_redefines_or_an_arm_defines_otherwise_is_not_read() {
        let (types, _) = entered(&[(
            "main.c",
            "typedef unsigned U;\ntypedef unsigned V;\nvoid f(void) { typedef int V; }\n\
             #ifdef A\ntypedef unsigned W;\n#else\ntypedef int W;\n#endif\n\
             typedef const unsigned C;\n",
        )]);
        let typedefs = types.agreeing_typedefs();
        assert!(typedefs.contains_key("U"));
        assert!(!typedefs.contains_key("V"));
        assert!(!typedefs.contains_key("W"));
        assert!(typedefs.contains_key("C"));
    }

    #[test]
    fn types_answer_only_for_the_text_they_were_entered_for() {
        let (_, source) = entered(&[("main.c", "typedef unsigned U;\n")]);
        assert!(of(&source).is_some());
        assert!(of("typedef unsigned U;\n ").is_none());
        forget();
        assert!(of(&source).is_none());
    }
}
