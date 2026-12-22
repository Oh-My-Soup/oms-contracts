//! The conformance checks accept a module that follows the protocol and find the ones that do not.

#![forbid(unsafe_code)]

use oms_conformance::{
    ConformanceError, ModuleCommand, check_handshake, check_module, check_sample_call,
    check_stale_epoch, check_tool_list,
};

fn test_module() -> ModuleCommand {
    ModuleCommand::new(env!("CARGO_BIN_EXE_oms_conformance_test_module"))
        .with_sample_call("echo", serde_json::json!({ "text": "hello" }))
}

fn raw(mode: &str) -> ModuleCommand {
    test_module().with_arg("--raw").with_arg(mode)
}

#[tokio::test]
async fn a_module_built_with_the_sdk_passes_all_checks() {
    let results = check_module(&test_module()).await;
    assert_eq!(results.len(), 8);
    for check in results {
        assert_eq!(check.result, Ok(()), "{}", check.name);
    }
}

#[tokio::test]
async fn a_module_that_ignores_its_credit_is_found() {
    let module = raw("ignore-credit");
    assert_eq!(check_tool_list(&module).await, Ok(()));
    let result = check_sample_call(&module).await;
    assert!(
        matches!(&result, Err(ConformanceError::Violation(text)) if text.contains("credit")),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_correct_module_of_the_first_protocol_version_passes() {
    let module = raw("first-version");
    assert_eq!(check_handshake(&module).await, Ok(()));
    assert_eq!(check_sample_call(&module).await, Ok(()));
}

#[tokio::test]
async fn a_second_terminal_frame_is_found() {
    let result = check_sample_call(&raw("second-terminal")).await;
    assert!(
        matches!(result, Err(ConformanceError::Violation(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_module_that_accepts_a_stale_epoch_is_found() {
    let module = raw("ignore-epoch");
    assert_eq!(check_tool_list(&module).await, Ok(()));
    let result = check_stale_epoch(&module).await;
    assert!(
        matches!(result, Err(ConformanceError::Violation(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_program_that_does_not_exist_cannot_be_started() {
    let result = check_tool_list(&ModuleCommand::new("/nonexistent/oms-module")).await;
    assert!(
        matches!(result, Err(ConformanceError::Start(_))),
        "{result:?}"
    );
}
