//! Host side: checks the callbacks of a running call against its grant and runs them.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
};

use oms_contracts::{AuthorizationBinding, CapabilitySpec, RelativeResourcePath, ResourceHandleId};
use oms_wire::{
    IncomingHostCall, WireError,
    proto::{self, WireFaultCode, host_call, host_reply},
};

use crate::{
    error::SdkError,
    fs_grant::{authorize_fs_list, authorize_fs_read, scrub_stale_epoch},
    traits::{HostCapProxy, HostFsListRequest, HostFsReadRequest},
};

/// Host-owned authorization context recorded for an in-flight RPC invocation.
///
/// Stored strictly on the host side keyed by wire `request_id` so untrusted plugins
/// can NEVER forge fencing epochs or bypass `granted_capabilities` via wire `HostCall` fields.
#[derive(Debug, Clone)]
pub(super) struct ActiveInvocationAuth {
    pub(super) binding: Option<AuthorizationBinding>,
    pub(super) granted_capabilities: Vec<CapabilitySpec>,
}

/// RAII guard guaranteeing that an invocation's host-side authorization entry is
/// removed from `active_invocations` on completion, cancellation, or drop.
pub(super) struct ActiveInvocationGuard {
    pub(super) active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>>,
    pub(super) request_id: u64,
}

impl ActiveInvocationGuard {
    pub(super) fn remove_now(&self) {
        let mut guard = self
            .active_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.request_id);
    }
}

impl Drop for ActiveInvocationGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Run a broker call until it ends. `None` means that the connection was torn down first, which the
/// endpoint also does when the callback deadline expires.
async fn until_closed<T>(
    call: impl Future<Output = Result<T, SdkError>>,
    closed: impl Future<Output = WireError>,
) -> Option<Result<T, SdkError>> {
    tokio::select! {
        result = call => Some(result),
        _ = closed => None,
    }
}

/// Check a `HostCall` against the grant of its parent invocation, run it and reply.
///
/// A call that is still running when the parent is cancelled runs to its end, because a blocking
/// read cannot be stopped and must keep its callback slot. The endpoint then replies with a denial
/// and not with the content.
#[expect(
    clippy::let_underscore_must_use,
    reason = "a reply fails only when the connection is closed or torn down, so no plugin is left to answer"
)]
pub(super) async fn dispatch_host_call(
    cb: IncomingHostCall,
    host_caps: Arc<dyn HostCapProxy>,
    active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>>,
) {
    // 1. Fail closed on orphan, post-completion, or cancelled parent invocations.
    let auth = if cb.is_parent_active() {
        let guard = active_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&cb.parent_request_id()).cloned()
    } else {
        None
    };
    let Some(auth) = auth else {
        let _ = cb.reply_error(
            WireFaultCode::CapabilityDenied,
            "unknown or completed parent invocation",
        );
        return;
    };

    // 2. Authoritative Host Binding Override:
    //    Require a host-owned AuthorizationBinding and NEVER trust untrusted wire epochs.
    let Some(ref binding) = auth.binding else {
        let _ = cb.reply_error(
            WireFaultCode::CapabilityDenied,
            "missing host authorization binding",
        );
        return;
    };

    match cb.call().payload.clone() {
        Some(host_call::Payload::FsRead(wire_req)) => {
            let root_handle = match ResourceHandleId::new(wire_req.root_handle) {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };
            let relative_path = match RelativeResourcePath::parse(&wire_req.relative_path) {
                Ok(path) => path,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };

            // 3. Explicit granted_capabilities containment check BEFORE calling host_caps.
            if !authorize_fs_read(
                &auth.granted_capabilities,
                &root_handle,
                &relative_path,
                u64::from(wire_req.max_bytes),
            ) {
                let _ = cb.reply_error(
                    WireFaultCode::CapabilityDenied,
                    "capability denied by host grant",
                );
                return;
            }

            let req = HostFsReadRequest {
                root_handle,
                relative_path,
                offset: wire_req.offset,
                // A larger read would not fit in the reply frame. The plugin sees `eof: false` and
                // can continue from the next offset.
                max_bytes: wire_req
                    .max_bytes
                    .min(u32::try_from(cb.max_reply_bytes()).unwrap_or(u32::MAX)),
                lease_epoch: binding.lease_epoch,
                policy_epoch: binding.policy_epoch,
                capability_epoch: binding.capability_epoch,
            };

            match until_closed(host_caps.fs_read(req), cb.closed()).await {
                Some(Ok(resp)) => {
                    let _ = cb.reply(host_reply::Result::FsRead(proto::HostFsReadResponse {
                        content: resp.content,
                        eof: resp.eof,
                        total_size: resp.total_size,
                    }));
                }
                Some(Err(err)) => {
                    // 4. Scrub stale-epoch / epoch-fence errors to eliminate live-epoch oracle.
                    let (error, message) = scrub_stale_epoch(err);
                    let _ = cb.reply_error(error.to_wire_fault_code(), message);
                }
                None => {}
            }
        }

        Some(host_call::Payload::FsList(wire_req)) => {
            let root_handle = match ResourceHandleId::new(wire_req.root_handle) {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };
            let relative_path = match RelativeResourcePath::parse(&wire_req.relative_path) {
                Ok(path) => path,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };

            // 3. Explicit granted_capabilities containment check BEFORE calling host_caps.
            if !authorize_fs_list(&auth.granted_capabilities, &root_handle, &relative_path) {
                let _ = cb.reply_error(
                    WireFaultCode::CapabilityDenied,
                    "capability denied by host grant",
                );
                return;
            }

            let req = HostFsListRequest {
                root_handle,
                relative_path,
                max_entries: wire_req.max_entries,
                lease_epoch: binding.lease_epoch,
                policy_epoch: binding.policy_epoch,
                capability_epoch: binding.capability_epoch,
            };

            match until_closed(host_caps.fs_list(req), cb.closed()).await {
                Some(Ok(resp)) => {
                    let _ = cb.reply(host_reply::Result::FsList(proto::HostFsListResponse {
                        entries: resp
                            .entries
                            .into_iter()
                            .map(|entry| proto::HostFsDirEntry {
                                name: entry.name,
                                is_dir: entry.is_dir,
                                byte_size: entry.byte_size,
                            })
                            .collect(),
                        truncated: resp.truncated,
                    }));
                }
                Some(Err(err)) => {
                    // 4. Scrub stale-epoch / epoch-fence errors to eliminate live-epoch oracle.
                    let (error, message) = scrub_stale_epoch(err);
                    let _ = cb.reply_error(error.to_wire_fault_code(), message);
                }
                None => {}
            }
        }

        None => {
            let _ = cb.reply_error(WireFaultCode::ProtocolViolation, "HostCall missing payload");
        }
    }
}
