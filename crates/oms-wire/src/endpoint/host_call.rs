//! Host-side handle to a brokered callback that a plugin makes during an invocation.

use std::{future::Future, sync::Arc};

use super::state::EndpointInner;
use crate::{
    error::WireError,
    proto::{self, WireFaultCode, envelope::Body, host_reply},
};

/// Host-side handle to an incoming mid-invocation `HostCall` callback from a Plugin.
///
/// The connection is torn down when no reply is sent within `callback_deadline`. Dropping the
/// handle without a reply answers the call with an `InternalError`.
pub struct IncomingHostCall {
    inner: Arc<EndpointInner>,
    request_id: u64,
    parent_request_id: u64,
    call: proto::HostCall,
}

impl IncomingHostCall {
    pub(super) fn new(
        inner: &Arc<EndpointInner>,
        request_id: u64,
        parent_request_id: u64,
        call: proto::HostCall,
    ) -> Self {
        Self {
            inner: Arc::clone(inner),
            request_id,
            parent_request_id,
            call,
        }
    }

    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn parent_request_id(&self) -> u64 {
        self.parent_request_id
    }

    pub fn call(&self) -> &proto::HostCall {
        &self.call
    }

    /// Returns `true` iff the endpoint is still open and this callback's parent
    /// outbound stream is still active (not completed, dropped, or cancelled).
    pub fn is_parent_active(&self) -> bool {
        self.inner.is_authorized_parent(self.parent_request_id)
    }

    /// Bytes of content that fit in one reply.
    pub fn max_reply_bytes(&self) -> usize {
        self.inner.max_payload_bytes()
    }

    /// Resolves with the close reason once the connection is torn down, for example because this
    /// call ran past its deadline.
    pub fn closed(&self) -> impl Future<Output = WireError> + Send + 'static {
        self.inner.closed()
    }

    /// Reply to this `HostCall` over the reserved priority control channel.
    ///
    /// The plugin gets a `CapabilityDenied` error instead of the content if the parent
    /// invocation is cancelled before the reply leaves. A reply that does not fit in a frame is
    /// replaced with a `FrameTooLarge` error, which this method returns too.
    pub fn reply(self, result: host_reply::Result) -> Result<(), WireError> {
        let env = self.envelope(result);
        match self.inner.check_outbound(&env) {
            Ok(()) => self.send(env),
            Err(error) => {
                self.reply_error(error.to_fault_code(), error.to_string())?;
                Err(error)
            }
        }
    }

    /// Convenience helper to reply with a typed `HostCallError`.
    ///
    /// `OutcomeUnknown` becomes `InternalError` for a peer with wire protocol version 1.
    pub fn reply_error(
        self,
        code: WireFaultCode,
        message: impl Into<String>,
    ) -> Result<(), WireError> {
        let env = self.error_envelope(code, message);
        self.send(env)
    }

    fn envelope(&self, result: host_reply::Result) -> proto::Envelope {
        self.inner.envelope(
            self.request_id,
            self.parent_request_id,
            Body::HostReply(proto::HostReply {
                result: Some(result),
            }),
        )
    }

    fn error_envelope(&self, code: WireFaultCode, message: impl Into<String>) -> proto::Envelope {
        self.envelope(host_reply::Result::Error(proto::HostCallError {
            code: self.inner.known_fault_code(code) as i32,
            message: self.inner.bounded_text(message),
        }))
    }

    /// Free the callback slot and queue the reply. Only the first call sends one.
    fn send(&self, env: proto::Envelope) -> Result<(), WireError> {
        {
            let mut st = self.inner.lock_state();
            st.check_open()?;
            if st.inbound_callbacks.remove(&self.request_id).is_none() {
                return Ok(());
            }
        }
        self.inner.enqueue_control_nonblocking(env)
    }
}

impl Drop for IncomingHostCall {
    fn drop(&mut self) {
        if !self
            .inner
            .lock_state()
            .inbound_callbacks
            .contains_key(&self.request_id)
        {
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failed enqueue means the endpoint is closed or was just torn down"
        )]
        let _ = self.send(self.error_envelope(
            WireFaultCode::InternalError,
            "the host stopped before it answered the call",
        ));
    }
}
