//! Integration tests for `HttpCredentialBroker` pinned bounded HTTP streaming primitives.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, HttpBrokerRequest, HttpBrokerResponse, LeaseEpoch, PolicyEpoch, RedirectPolicy,
};
use oms_sdk::{
    HttpBrokerStreamResponse, HttpCredentialBroker, PinnedHttpResponseHead,
    PinnedHttpResponseStream, PinnedHttpStreamError, SdkError,
};
use tokio::sync::mpsc;

fn sample_request() -> HttpBrokerRequest {
    HttpBrokerRequest {
        method: "GET".to_owned(),
        url: "https://api.example.com/search".to_owned(),
        headers: BTreeMap::new(),
        body: Vec::new(),
        secret_handle: None,
        credential_header: None,
        credential_prefix: None,
        credential_scope: None,
        redirect_policy: RedirectPolicy::DenyAll,
        timeout_ms: 5_000,
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    }
}

fn sample_head(headers: BTreeMap<String, String>) -> PinnedHttpResponseHead {
    PinnedHttpResponseHead {
        status: 200,
        headers,
        final_url: "https://api.example.com/search".to_owned(),
        redirect_count: 0,
    }
}

struct UnpinnedOnlyBroker {
    unpinned: AtomicUsize,
    pinned: AtomicUsize,
    stream: AtomicUsize,
}

impl UnpinnedOnlyBroker {
    fn new() -> Self {
        Self {
            unpinned: AtomicUsize::new(0),
            pinned: AtomicUsize::new(0),
            stream: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned.fetch_add(1, Ordering::SeqCst);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"ok".to_vec(),
            final_url: req.url,
            redirect_count: 0,
        })
    }

    async fn execute_http_pinned(
        &self,
        _req: HttpBrokerRequest,
        _pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        self.pinned.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::CapabilityDenied("pinned disabled".into()))
    }

    async fn execute_http_stream(
        &self,
        _req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        self.stream.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::CapabilityDenied("stream disabled".into()))
    }
}

#[tokio::test]
async fn default_http_broker_execute_http_pinned_never_sends_an_unpinned_request() {
    struct StubBroker {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl HttpCredentialBroker for StubBroker {
        async fn execute_http(
            &self,
            req: HttpBrokerRequest,
        ) -> Result<HttpBrokerResponse, SdkError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(HttpBrokerResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"ok".to_vec(),
                final_url: req.url,
                redirect_count: 0,
            })
        }
    }

    let broker = StubBroker {
        calls: AtomicUsize::new(0),
    };
    let req = sample_request();
    let pinned: SocketAddr = "93.184.216.34:443".parse().unwrap();
    for addrs in [&[pinned][..], &[]] {
        assert!(matches!(
            broker.execute_http_pinned(req.clone(), addrs).await,
            Err(SdkError::CapabilityDenied(_))
        ));
    }
    assert_eq!(broker.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn default_http_broker_denies_pinned_stream_without_fallback() {
    let broker = Arc::new(UnpinnedOnlyBroker::new());
    let dyn_broker: Arc<dyn HttpCredentialBroker> = Arc::clone(&broker) as _;
    assert!(!dyn_broker.supports_pinned_http_stream());

    let req = sample_request();
    let pinned: SocketAddr = "93.184.216.34:443".parse().unwrap();
    for (addrs, limit) in [(&[pinned][..], 2_048), (&[][..], 2_048), (&[pinned][..], 0)] {
        assert!(matches!(
            dyn_broker
                .execute_http_pinned_stream(req.clone(), addrs, limit)
                .await,
            Err(SdkError::CapabilityDenied(_))
        ));
    }

    assert_eq!(broker.unpinned.load(Ordering::SeqCst), 0);
    assert_eq!(broker.pinned.load(Ordering::SeqCst), 0);
    assert_eq!(broker.stream.load(Ordering::SeqCst), 0);
}

#[test]
fn content_length_check_rejects_oversized_mixed_case_duplicate_and_overflowing_headers() {
    assert!(sample_head(BTreeMap::new()).check_content_length(0).is_ok());
    assert!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            "0".to_owned(),
        )]))
        .check_content_length(0)
        .is_ok()
    );
    assert_eq!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            "1".to_owned(),
        )]))
        .check_content_length(0),
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );
    assert!(
        sample_head(BTreeMap::from([(
            "Content-Length".to_owned(),
            "2048".to_owned(),
        )]))
        .check_content_length(2_048)
        .is_ok()
    );
    assert_eq!(
        sample_head(BTreeMap::from([(
            "Content-Length".to_owned(),
            "99999999".to_owned(),
        )]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(99_999_999),
        })
    );
    assert_eq!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            "512, 4096".to_owned(),
        )]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(4_096),
        })
    );
    assert_eq!(
        sample_head(BTreeMap::from([
            ("Content-Length".to_owned(), "10".to_owned()),
            ("content-length".to_owned(), "2049".to_owned()),
        ]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(2_049),
        })
    );
    assert_eq!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            "9999999999999999999999999999999999999999999999".to_owned(),
        )]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: None,
        })
    );
}

#[tokio::test]
async fn pinned_body_writer_enforces_source_cap_and_stops_when_consumer_drops() {
    let (mut writer, mut stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 10, 4);
    assert_eq!(writer.max_response_bytes(), 10);
    assert_eq!(stream.max_response_bytes(), 10);

    assert_eq!(writer.send_chunk(b"123456").await, Ok(true));
    assert_eq!(writer.send_chunk(b"").await, Ok(true));
    assert_eq!(writer.send_chunk(b"7890").await, Ok(true));
    assert_eq!(writer.send_chunk(b"").await, Ok(true));
    assert_eq!(writer.bytes_sent(), 10);

    let overflow = writer.send_chunk(b"!").await.unwrap_err();
    assert_eq!(
        overflow,
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 10,
            observed_bytes: Some(11),
        }
    );
    assert!(writer.is_closed());
    assert_eq!(writer.send_chunk(b"ignored").await, Ok(false));

    assert_eq!(
        stream.body_mut().next_chunk().await.unwrap(),
        Some(b"123456".to_vec())
    );
    assert_eq!(
        stream.body_mut().next_chunk().await.unwrap(),
        Some(b"7890".to_vec())
    );
    assert_eq!(stream.body().bytes_read(), 10);
    assert_eq!(stream.body_mut().next_chunk().await, Err(overflow));
    assert_eq!(stream.body_mut().next_chunk().await, Ok(None));

    // Consumer drop / close wakes writer.closed() while waiting on upstream AND causes
    // send_chunk to stop promptly with Ok(false).
    let (wait_writer, mut wait_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 64 * 1_024, 1);
    let waiter = tokio::spawn(async move {
        tokio::select! {
            () = wait_writer.closed() => true,
            () = tokio::time::sleep(Duration::from_secs(5)) => false,
        }
    });
    wait_stream.close();
    assert!(waiter.await.unwrap());

    let sent_chunks = Arc::new(AtomicUsize::new(0));
    let sent_bg = Arc::clone(&sent_chunks);
    let (mut flood_writer, mut flood_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 64 * 1_024, 1);
    let producer = tokio::spawn(async move {
        for _ in 0..64 {
            match flood_writer.send_chunk(&[b'x'; 1_024]).await {
                Ok(true) => {
                    sent_bg.fetch_add(1, Ordering::SeqCst);
                }
                Ok(false) | Err(_) => break,
            }
        }
    });
    flood_stream.close();
    producer.await.unwrap();
    assert!(sent_chunks.load(Ordering::SeqCst) <= 2);
}

#[tokio::test]
async fn collect_bounded_rejects_oversized_content_length_before_reading_chunks() {
    let sent_chunks = Arc::new(AtomicUsize::new(0));
    let sent_bg = Arc::clone(&sent_chunks);
    let head = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "99999999".to_owned(),
    )]));
    let (mut writer, stream) = PinnedHttpResponseStream::channel(head, 2_048, 1);
    let producer = tokio::spawn(async move {
        for _ in 0..16 {
            match writer.send_chunk(&[b'a'; 512]).await {
                Ok(true) => {
                    sent_bg.fetch_add(1, Ordering::SeqCst);
                }
                Ok(false) | Err(_) => break,
            }
        }
    });

    let err = stream
        .collect_bounded(2_048, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(99_999_999),
        }
    );
    producer.await.unwrap();
    assert!(sent_chunks.load(Ordering::SeqCst) <= 1);
}

#[tokio::test]
async fn collect_bounded_enforces_defense_in_depth_on_unbounded_raw_channel() {
    let sent_chunks = Arc::new(AtomicUsize::new(0));
    let sent_bg = Arc::clone(&sent_chunks);
    let (tx, rx) = mpsc::channel(1);
    let producer = tokio::spawn(async move {
        for _ in 0..64 {
            if tx.send(Ok(vec![b'z'; 1_024])).await.is_err() {
                break;
            }
            sent_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let stream = PinnedHttpResponseStream::new(sample_head(BTreeMap::new()), 2_048, rx);
    // Passing a larger caller ceiling (8_192) must never raise the stream's 2_048 ceiling.
    let err = stream
        .collect_bounded(8_192, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(3_072),
        }
    );
    producer.await.unwrap();
    assert!(sent_chunks.load(Ordering::SeqCst) <= 4);
}

#[tokio::test]
async fn collect_bounded_accounts_for_bytes_read_before_collect_and_enforces_caps() {
    let (mut writer, stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 4_096, 4);
    let (_head, mut body) = stream.into_parts();
    assert_eq!(writer.send_chunk(&[b'a'; 1_000]).await, Ok(true));
    assert_eq!(writer.send_chunk(&[b'b'; 800]).await, Ok(true));
    drop(writer);

    let first = body.next_chunk().await.unwrap().unwrap();
    assert_eq!(first.len(), 1_000);
    assert_eq!(body.bytes_read(), 1_000);

    // Remaining 800 bytes push cumulative bytes (1,800) past tightened limit (1,500).
    let err = body
        .collect_bounded(1_500, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 1_500,
            observed_bytes: Some(1_800),
        }
    );
}

#[tokio::test]
async fn collect_bounded_succeeds_at_exact_cap_and_handles_zero_cap_strictly() {
    let head = PinnedHttpResponseHead {
        status: 201,
        headers: BTreeMap::from([("content-length".to_owned(), "2048".to_owned())]),
        final_url: "https://api.example.com/items".to_owned(),
        redirect_count: 0,
    };
    let (mut writer, stream) = PinnedHttpResponseStream::channel(head.clone(), 4_096, 2);
    let producer = tokio::spawn(async move {
        assert_eq!(writer.send_chunk(&[b'a'; 1_024]).await, Ok(true));
        assert_eq!(writer.send_chunk(&[b'b'; 1_024]).await, Ok(true));
    });

    let resp = stream
        .collect_bounded(2_048, Duration::from_secs(5))
        .await
        .unwrap();
    producer.await.unwrap();
    assert_eq!(resp.status, 201);
    assert_eq!(resp.headers, head.headers);
    assert_eq!(resp.final_url, head.final_url);
    assert_eq!(resp.redirect_count, 0);
    assert_eq!(resp.body.len(), 2_048);

    // Zero cap accepts empty body and rejects any non-empty chunk.
    let (zero_writer, zero_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 0, 1);
    drop(zero_writer);
    let empty = zero_stream
        .collect_bounded(0, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(empty.body, Vec::<u8>::new());

    let (mut zero_writer_err, zero_stream_err) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 0, 1);
    assert_eq!(
        zero_writer_err.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );
    assert_eq!(
        zero_stream_err
            .collect_bounded(0, Duration::from_secs(5))
            .await
            .unwrap_err(),
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        }
    );
}

#[tokio::test]
async fn collect_bounded_enforces_deadline_handles_rejected_stream_and_converts_sdk_errors() {
    let (stalled_writer, stalled_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 2_048, 1);
    let err = stalled_stream
        .collect_bounded(2_048, Duration::from_millis(25))
        .await
        .unwrap_err();
    assert!(matches!(err, PinnedHttpStreamError::TimedOut(_)));
    assert!(stalled_writer.is_closed());

    let pre_failed = PinnedHttpResponseStream::rejected(
        sample_head(BTreeMap::new()),
        1_024,
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 1_024,
            observed_bytes: Some(4_096),
        },
    );
    assert_eq!(
        pre_failed
            .collect_bounded(2_048, Duration::from_secs(5))
            .await
            .unwrap_err(),
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 1_024,
            observed_bytes: Some(4_096),
        }
    );

    let sdk_too_large: SdkError = PinnedHttpStreamError::ResponseTooLarge {
        limit_bytes: 1_024,
        observed_bytes: Some(2_048),
    }
    .into();
    assert!(matches!(sdk_too_large, SdkError::ConnectionLost(_)));

    let sdk_timeout: SdkError = PinnedHttpStreamError::TimedOut("deadline".into()).into();
    assert_eq!(sdk_timeout, SdkError::TimedOut("deadline".into()));

    let sdk_denied: SdkError =
        PinnedHttpStreamError::Sdk(SdkError::CapabilityDenied("denied".into())).into();
    assert_eq!(sdk_denied, SdkError::CapabilityDenied("denied".into()));
}
