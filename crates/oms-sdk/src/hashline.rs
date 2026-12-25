//! Canonical Hashline patch tokenizer, section splitter, and AST parser shared across OMS
//! modules (`CS-85`).
//!
//! Provides a single source of truth for parsing `[PATH#TAG]` file sections and Hashline
//! operations (`PUT`, `CUT`, `REM`, `MV`) so both editing tools (`oms-tool-edit`) and
//! security/sandbox gates (`oms-middleware-core` Plan Mode) agree on exact patch grammar.

mod error;
mod parser;
mod patch;
mod tokenizer;
mod types;

pub use self::{
    error::{EditError, Rejection},
    parser::{ParsedSectionOps, is_not_cut, parse_section_tokens, validate_file_ops},
    patch::{Patch, PatchSection, SectionTag, parse_patch},
    tokenizer::{BlockTarget, ParsedRange, Token, tokenize_all},
    types::{Anchor, BlockMode, BlockSpan, Cursor, Edit, FileOp, PasteTarget},
};

/// Number of hexadecimal characters in a hashline snapshot tag.
pub const FILE_HASH_LENGTH: usize = 4;

/// Sentinel tag used to create a brand-new file exclusively (`[path#NEW]`).
pub const NEW_FILE_TAG: &str = "NEW";

/// Whether `tag` is a valid 4-hex snapshot tag (case-insensitive hex digits).
#[must_use]
pub fn is_snapshot_tag(tag: &str) -> bool {
    tag.len() == FILE_HASH_LENGTH && tag.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_headers_with_spaced_tags_and_full_put_cut_forms() {
        let patch = parse_patch(
            "*** Begin Patch\n\
             [\"x-plan.md\"# 1A2B]\n\
             PUT 1.=2:\n\
             +first line\n\
             +second line\n\
             PUT <1:\n\
             +top header\n\
             PUT >$:\n\
             +footer\n\
             PUT 3*:\n\
             +replaced block\n\
             PUT >3*:\n\
             +after block\n\
             CUT 4.=5 @saved\n\
             PUT 6.=6 @saved\n\
             CUT 7*\n\
             PUT >8\n\
             *** End Patch\n",
        )
        .unwrap();

        assert_eq!(patch.sections.len(), 1);
        let section = &patch.sections[0];
        assert_eq!(section.path(), "x-plan.md");
        assert_eq!(section.tag(), &SectionTag::Hash("1A2B".to_owned()));
        assert_eq!(section.header_line(), 2);
        assert!(!section.is_header_only());
        assert_eq!(section.collect_anchor_lines(), vec![1, 2, 3, 4, 5, 6, 7, 8]);

        let ops = section.parse_body().unwrap();
        assert_eq!(ops.file_ops(), []);
        assert_eq!(ops.edits().len(), 9);
    }

    #[test]
    fn parses_rem_and_mv_into_file_ops_and_enforces_cut_before_rem() {
        let rem_patch = parse_patch("[old.md#ABCD]\nCUT 1.=2 @moved\nREM\n").unwrap();
        let rem_ops = rem_patch.sections[0].parse_body().unwrap();
        assert_eq!(rem_ops.file_ops(), &[FileOp::Remove]);
        assert_eq!(rem_ops.edits().len(), 1);

        let mv_patch = parse_patch("[src.md#ABCD]\nMV \"dest dir/new.md\"\n").unwrap();
        let mv_ops = mv_patch.sections[0].parse_body().unwrap();
        assert_eq!(
            mv_ops.file_ops(),
            &[FileOp::Move {
                dest: "dest dir/new.md".to_owned()
            }]
        );

        let put_with_rem = parse_patch("[old.md#ABCD]\nPUT 1.=1:\n+x\nREM\n").unwrap();
        assert_eq!(
            put_with_rem.sections[0].parse_body().unwrap_err().kind,
            Rejection::Parse
        );

        let after_rem = parse_patch("[old.md#ABCD]\nREM\nCUT 1.=1\n").unwrap();
        assert_eq!(
            after_rem.sections[0].parse_body().unwrap_err().kind,
            Rejection::Parse
        );
    }

    #[test]
    fn preserves_non_adjacent_section_order_coalesces_adjacent_and_rejects_malformed_envelopes() {
        let interleaved = parse_patch(
            "[a.md#NEW]\nPUT >$:\n+a1\n[a.md#NEW]\nPUT >$:\n+a2\n[b.md#1234]\nCUT 1.=1\n[a.md#NEW]\nPUT >$:\n+a3\n",
        )
        .unwrap();
        let paths: Vec<&str> = interleaved
            .sections
            .iter()
            .map(PatchSection::path)
            .collect();
        assert_eq!(paths, vec!["a.md", "b.md", "a.md"]);

        assert_eq!(
            parse_patch("[a.md#1234]\nPUT >$:\n+ok\n[a.md#5678]\nPUT >$:\n+bad\n")
                .unwrap_err()
                .kind,
            Rejection::Parse
        );
        assert_eq!(
            parse_patch("*** Begin Patch\n[a.md#NEW]\nPUT >$:\n+ok\n")
                .unwrap_err()
                .kind,
            Rejection::Parse
        );
        assert_eq!(
            parse_patch("[a.md#NEW]\n*** Abort\n").unwrap_err().kind,
            Rejection::InvalidInput
        );

        let header_only = parse_patch("[a.md#NEW]\n\n").unwrap();
        assert!(header_only.sections[0].is_header_only());
    }
}
