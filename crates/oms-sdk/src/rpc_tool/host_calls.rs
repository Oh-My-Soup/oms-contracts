//! Host side: checks the callbacks of a running call against its grant and runs them.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{AuthorizationBinding, CapabilitySpec, RelativeResourcePath, ResourceHandleId};
use oms_wire::{
    IncomingHostCall,
    proto::{self, WireFaultCode, host_call, host_reply},
};

use super::CallFault;
use crate::{
    error::SdkError,
    fs_grant::{authorize_fs_list, authorize_fs_read, scrub_stale_epoch},
    traits::{HostCapProxy, HostFsListRequest, HostFsReadRequest},
};

/// Host-owned authorization context recorded for an in-flight RPC invocation.
#[derive(Debug, Clone)]
pub(super) struct ActiveInvocationAuth {
    pub(super) binding: Option<AuthorizationBinding>,
    pub(super) granted_capabilities: Vec<CapabilitySpec>,
}

/// The authorization of each running call, by its wire `request_id`.
///
/// Stored strictly on the host side so untrusted plugins can NEVER forge fencing epochs or bypass
/// `granted_capabilities` via wire `HostCall` fields.
#[derive(Clone, Default)]
pub(super) struct ActiveInvocations(Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>>);

impl ActiveInvocations {
    pub(super) fn lock(&self) -> MutexGuard<'_, HashMap<u64, ActiveInvocationAuth>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// RAII guard guaranteeing that an invocation's host-side authorization entry is
/// removed from the [`ActiveInvocations`] on completion, cancellation, or drop.
pub(super) struct ActiveInvocationGuard {
    pub(super) active_invocations: ActiveInvocations,
    pub(super) request_id: u64,
}

impl ActiveInvocationGuard {
    pub(super) fn remove_now(&self) {
        self.active_invocations.lock().remove(&self.request_id);
    }
}

impl Drop for ActiveInvocationGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Check a `HostCall` against the grant of its parent invocation, run it and reply.
///
/// A call that is still running when the parent is cancelled runs to its end, because a blocking
/// read cannot be stopped and must keep its callback slot. The endpoint then replies with a denial
/// and not with the content.
pub(super) async fn dispatch_host_call(
    cb: IncomingHostCall,
    host_caps: Arc<dyn HostCapProxy>,
    active_invocations: ActiveInvocations,
) {
    let result = tokio::select! {
        result = run_host_call(&cb, &*host_caps, &active_invocations) => result,
        // The connection was torn down, which the endpoint also does when the callback deadline
        // expires.
        _ = cb.closed() => return,
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a reply fails only when the connection is closed or torn down, so no plugin is left to answer"
    )]
    let _ = match result {
        Ok(result) => cb.reply(result),
        Err(fault) => cb.reply_error(fault.code, fault.message),
    };
}

async fn run_host_call(
    cb: &IncomingHostCall,
    host_caps: &dyn HostCapProxy,
    active_invocations: &ActiveInvocations,
) -> Result<host_reply::Result, CallFault> {
    // The parent can have ended, been cancelled or never existed.
    let auth = cb
        .is_parent_active()
        .then(|| {
            active_invocations
                .lock()
                .get(&cb.parent_request_id())
                .cloned()
        })
        .flatten()
        .ok_or_else(|| denied("unknown or completed parent invocation"))?;
    // The epochs come from the binding that the host made, and never from the plugin.
    let binding = auth
        .binding
        .ok_or_else(|| denied("missing host authorization binding"))?;
    let check_grant = |is_granted: bool| {
        if is_granted {
            Ok(())
        } else {
            Err(denied("capability denied by host grant"))
        }
    };

    match &cb.call().payload {
        Some(host_call::Payload::FsRead(request)) => {
            let (root_handle, relative_path) =
                parse_target(&request.root_handle, &request.relative_path)?;
            check_grant(authorize_fs_read(
                &auth.granted_capabilities,
                &root_handle,
                &relative_path,
                u64::from(request.max_bytes),
            ))?;
            // A larger read would not fit in the reply frame. The plugin sees `eof: false` and can
            // continue from the next offset.
            let max_reply_bytes = u32::try_from(cb.max_reply_bytes()).unwrap_or(u32::MAX);
            let response = host_caps
                .fs_read(HostFsReadRequest {
                    root_handle,
                    relative_path,
                    offset: request.offset,
                    max_bytes: request.max_bytes.min(max_reply_bytes),
                    lease_epoch: binding.lease_epoch,
                    policy_epoch: binding.policy_epoch,
                    capability_epoch: binding.capability_epoch,
                })
                .await
                .map_err(broker_fault)?;
            Ok(host_reply::Result::FsRead(proto::HostFsReadResponse {
                content: response.content,
                eof: response.eof,
                total_size: response.total_size,
            }))
        }

        Some(host_call::Payload::FsList(request)) => {
            let (root_handle, relative_path) =
                parse_target(&request.root_handle, &request.relative_path)?;
            check_grant(authorize_fs_list(
                &auth.granted_capabilities,
                &root_handle,
                &relative_path,
            ))?;
            let response = host_caps
                .fs_list(HostFsListRequest {
                    root_handle,
                    relative_path,
                    max_entries: request.max_entries,
                    lease_epoch: binding.lease_epoch,
                    policy_epoch: binding.policy_epoch,
                    capability_epoch: binding.capability_epoch,
                })
                .await
                .map_err(broker_fault)?;
            Ok(host_reply::Result::FsList(proto::HostFsListResponse {
                entries: response
                    .entries
                    .into_iter()
                    .map(|entry| proto::HostFsDirEntry {
                        name: entry.name,
                        is_dir: entry.is_dir,
                        byte_size: entry.byte_size,
                    })
                    .collect(),
                truncated: response.truncated,
            }))
        }

        None => Err(CallFault::new(
            WireFaultCode::ProtocolViolation,
            "HostCall missing payload",
        )),
    }
}

fn parse_target(
    root_handle: &str,
    relative_path: &str,
) -> Result<(ResourceHandleId, RelativeResourcePath), CallFault> {
    let root_handle =
        ResourceHandleId::new(root_handle).map_err(|error| denied(error.to_string()))?;
    let relative_path =
        RelativeResourcePath::parse(relative_path).map_err(|error| denied(error.to_string()))?;
    Ok((root_handle, relative_path))
}

fn denied(message: impl Into<String>) -> CallFault {
    CallFault::new(WireFaultCode::CapabilityDenied, message)
}

/// The plugin must not learn the live epochs from the error of a broker.
fn broker_fault(error: SdkError) -> CallFault {
    let (error, message) = scrub_stale_epoch(error);
    CallFault::new(error.to_wire_fault_code(), message)
}
