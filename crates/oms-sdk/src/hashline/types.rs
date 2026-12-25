//! Core AST types for parsed Hashline edit operations.

/// 1-indexed line anchor within a file snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Anchor {
    pub line: u32,
}

impl Anchor {
    #[must_use]
    pub const fn new(line: u32) -> Self {
        Self { line }
    }
}

/// Gap insertion target relative to lines or file boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cursor {
    /// Before line 1 (`<1`).
    Bof,
    /// After the final line (`>$`).
    Eof,
    /// Immediately before an anchored line (`<N`).
    BeforeAnchor(Anchor),
    /// Immediately after an anchored line (`>N`).
    AfterAnchor(Anchor),
}

/// Target location for a register paste operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasteTarget {
    /// Replace an inclusive line span (`PUT N.=M @reg`).
    Span { start: Anchor, end: Anchor },
    /// Insert into a gap (`PUT <N @reg`, `PUT >N @reg`, `PUT <1 @reg`, `PUT >$ @reg`).
    Gap { cursor: Cursor },
}

/// Whether a block operation replaces the resolved block or inserts after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockMode {
    Replace,
    InsertAfter,
}

/// Inclusive 1-indexed line span of a resolved syntactic/structural block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSpan {
    pub start: u32,
    pub end: u32,
    pub kind: &'static str,
}

/// Atomic edit operation lowered from hashline hunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    /// Insert a single line at `cursor` (`replacement == true` when part of `PUT N.=M:`).
    Insert {
        cursor: Cursor,
        text: String,
        replacement: bool,
    },
    /// Delete a single line at `anchor`.
    Delete { anchor: Anchor },
    /// Replace an inclusive span with `lines` (`PUT N.=M:`). It stays a span until the number of
    /// lines of the file is known, so a huge `M` costs nothing.
    Replace {
        start: Anchor,
        end: Anchor,
        lines: Vec<String>,
    },
    /// Unresolved block edit (`PUT N*:`, `PUT >N*:`, `PUT N* @reg`, `PUT >N* @reg`).
    Block {
        anchor: Anchor,
        mode: BlockMode,
        lines: Vec<String>,
        register: Option<String>,
    },
    /// Cut an inclusive span (`CUT N.=M [@reg]`) into anonymous or named register.
    Cut {
        start: Anchor,
        end: Anchor,
        register: Option<String>,
    },
    /// Cut a structural block (`CUT N* [@reg]`) into anonymous or named register.
    CutBlock {
        anchor: Anchor,
        register: Option<String>,
    },
    /// Paste from anonymous (`None`) or named (`Some(name)`) register.
    Paste {
        at: PasteTarget,
        register: Option<String>,
    },
}

/// Whole-file directive within a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOp {
    /// Delete the file (`REM`).
    Remove,
    /// Move/rename the file (`MV DEST`).
    Move { dest: String },
}
