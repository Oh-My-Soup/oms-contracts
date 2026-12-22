//! Startup and shutdown of a tool binary that serves RPC over stdin and stdout
//! (RFC-0001 §4.2, §4.4 Slot 3).

#![expect(
    clippy::print_stderr,
    reason = "startup and exit errors of a tool binary go to stderr; stdout carries only RPC frames"
)]

use std::{future::Future, process::ExitCode, time::Duration};

use oms_contracts::ConnectionEpoch;

use crate::error::SdkError;

/// Longest time that blocking tasks can delay the exit of the process.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

/// Parse the value of the `--connection-epoch` argument.
pub fn parse_connection_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|error| format!("invalid --connection-epoch `{raw}`: {error}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

/// Run `server` on a new `current_thread` runtime until the connection ends, and return the exit
/// code of the process. Errors go to stderr after the name of the `program`.
///
/// Do not call this from inside another Tokio runtime.
pub fn run_stdio_server<F>(program: &str, server: F) -> ExitCode
where
    F: Future<Output = Result<(), SdkError>>,
{
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("{program}: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = runtime.block_on(server);
    runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{program}: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_epoch_must_be_a_positive_number() {
        assert_eq!(parse_connection_epoch("9"), Ok(ConnectionEpoch::new(9)));
        assert_eq!(
            parse_connection_epoch("0"),
            Err("--connection-epoch must be >= 1".to_owned())
        );
        assert_eq!(
            parse_connection_epoch("-1"),
            Err("invalid --connection-epoch `-1`: invalid digit found in string".to_owned())
        );
    }
}
