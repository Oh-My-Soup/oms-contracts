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
| `oms-conformance` | Tests for the types, protocol and SDK |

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

In `main`, `parse_connection_epoch` reads the `--connection-epoch` argument, and `run_stdio_server` runs the server and returns the exit code of the process.

`Tool::execute` receives a context with a cancel signal, a progress reporter and `host_caps`. Use `host_caps` to read files and list directories through the host. [oms-tool-files](https://github.com/Oh-My-Soup/oms-tool-files) is a small complete example.

## Development

Requires Rust 1.100.1. No other repos are needed.

```bash
cargo test
```

## License

[MIT](LICENSE)
