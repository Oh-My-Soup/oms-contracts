# oms-contracts

Shared types, traits and wire protocol for [OMS](https://github.com/Oh-My-Soup/oms-next) modules. Modules and the [engine](https://github.com/Oh-My-Soup/oms-engine) both depend on this repo.

## Crates

| Crate | Provides |
| --- | --- |
| `oms-contracts` | Plain data types: IDs, messages, tool descriptors, permissions, frontend commands and events, and the `oms-module.toml` parser |
| `oms-sdk` | The async traits a module implements, `RpcToolServer` and `RpcToolClient` for tools that run in their own process, and the epoch, clock and prompt contribution sources that a host gives to providers |
| `oms-provider-support` | Code shared by the model providers: SSE and `<think>` parsing, credential scrubbing, error bodies, replay payloads, tool results and projection constraints |
| `oms-wire` | The Protobuf protocol between the engine and tool processes, with frame limits, flow control and deadlines |
| `oms-wit` | The WebAssembly component interface for tools, in `wit/oms.wit` |
| `oms-conformance` | Checks that a module author can run against a module binary, and the tests for the types, protocol and SDK |

## Writing a module

Each module has an `oms-module.toml` that names its interface, how it runs, and the permissions it needs. Implement the `oms-sdk` trait for the kind of module you are writing:

| Module | Trait |
| --- | --- |
| Model provider | `Provider` |
| Memory | `MemorySystem` |
| Observer | `TrajectoryObserver` |
| Tool | `Tool` |
| Session storage | `SessionStore` |
| Middleware | `Middleware` |

Frontends have no trait of their own. They display `EngineEvent` values and implement `TrustedApprovalChannel` to answer approval requests.

A module with `transport = "static_rust"` is a library linked into the host binary. A tool with `transport = "native_rpc_stdio"` is a separate program that serves its tools over stdin and stdout:

```rust
use std::sync::Arc;

use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
use oms_sdk::{default_handshake_info, RpcToolServer, SdkError};
use oms_wire::WireLimits;

async fn serve() -> Result<(), SdkError> {
    let info = default_handshake_info(
        "example/tool-echo",
        "0.1.0",
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &WireLimits::default(),
    );
    RpcToolServer::new(info)
        .with_tool(Arc::new(EchoTool)) // your `Tool` implementation
        .serve_stdio(ConnectionEpoch::initial())
        .await
}
```

In `main`, `parse_connection_epoch` reads the `--connection-epoch` argument, and `run_stdio_server` runs the server and returns the exit code of the process. The host adds `--connection-epoch <n>` after the other arguments, so the program must accept it. With `ConnectionEpoch::initial()`, as in the example, the server takes the epoch that the host announces.

`Tool::execute` receives a context with a cancel signal, a progress reporter and `host_caps`. Use `host_caps` to read files and list directories through the host. [oms-tool-files](https://github.com/Oh-My-Soup/oms-tool-files) is a small complete example.

A tool can override `Tool::invocation_capabilities` to name the permissions that one call needs from its arguments. Without it, the user is asked for everything in the descriptor.

Two calls of the same batch run one after the other if their conflict footprints share a lock key, or if one writes what the other uses. Set `conflict_footprint` in the descriptor, or override `Tool::invocation_footprint` if it depends on the arguments. A tool that is compiled into the program can also wait for the earlier calls of its batch with `earlier_settled` of the context. In a tool that runs in its own process, that wait returns an error.

### Limits

Each call has its own limits, and a call that breaks them fails alone:

- A request, progress update, result or host reply must fit in one frame of 1 MiB. Results are JSON, where some characters take up to six bytes.
- A progress update must fit in the credit of the call, which is 256 KiB by default. Each update costs at least 4 KiB of credit. A module that speaks only protocol 0.1.0 has 16 KiB, and its updates cost their encoded size.
- A module can have 128 tools. A result can have 256 content blocks and 64 artifacts.

The connection ends, and the host stops the process, when a module breaks the protocol, sends more than its credit, or does not finish a call, end a cancelled call or read its input in time.

### Versions

`version_range` names the interface versions that the module supports, and `protocol_range` the versions of the RPC protocol. A native RPC module without a `protocol_range` counts as `^0.1.0`. The host refuses a module when no `[[interfaces]]` entry fits, when the manifest schema is not compatible, or when both sides have no wire protocol version in common. An unknown entry in `negotiated_features` is allowed and has no effect.

### Checking a module

Add `oms-conformance` as a dev-dependency and run its checks against your binary:

```rust
use oms_conformance::{ModuleCommand, check_module};

#[tokio::test]
async fn follows_the_protocol() {
    let module = ModuleCommand::new(env!("CARGO_BIN_EXE_tool-echo"))
        .with_sample_call("echo", serde_json::json!({ "text": "hello" }));
    for check in check_module(&module).await {
        assert_eq!(check.result, Ok(()), "{}", check.name);
    }
}
```

The module runs without the OMS sandbox, so the sample call should be harmless.

## Development

Requires Rust 1.100.1. No other repos are needed.

```bash
cargo test
```

## License

[MIT](LICENSE)
