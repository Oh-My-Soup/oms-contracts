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
    HttpBrokerStreamResponse, HttpCredentialBroker, PinnedHttpBodyStream, PinnedHttpResponseHead,
    PinnedHttpResponseStream, PinnedHttpStreamError, PinnedHttpStreamFrame, SdkError,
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
    head_with_status(200, headers)
}

fn head_with_status(status: u16, headers: BTreeMap<String, String>) -> PinnedHttpResponseHead {
    PinnedHttpResponseHead {
        status,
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

    // Identical duplicate values (including HTTP OWS space/tab padding) are accepted.
    assert!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            " 512\t,  512 ".to_owned(),
        )]))
        .check_content_length(2_048)
        .is_ok()
    );
    assert!(
        sample_head(BTreeMap::from([
            ("Content-Length".to_owned(), "512".to_owned()),
            ("content-length".to_owned(), "\t512 ".to_owned()),
        ]))
        .check_content_length(2_048)
        .is_ok()
    );

    // Conflicting duplicate values within cap fail closed as ConnectionLost (RFC 9112 §6.3).
    assert!(matches!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            "10, 20".to_owned(),
        )]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        sample_head(BTreeMap::from([
            ("Content-Length".to_owned(), "10".to_owned()),
            ("content-length".to_owned(), "20".to_owned()),
        ]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // Oversized valid value still reports ResponseTooLarge even beside malformed values.
    assert_eq!(
        sample_head(BTreeMap::from([(
            "content-length".to_owned(),
            "abc, 99999999".to_owned(),
        )]))
        .check_content_length(2_048),
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(99_999_999),
        })
    );

    // Malformed, signed, empty, and non-OWS-padded Content-Length values fail closed.
    for bad in [
        "",
        "   ",
        "-1",
        "+99999999",
        "10, ",
        "abc",
        "99999999 bytes",
        "10\r\n",
        "10\u{00a0}",
    ] {
        assert!(
            matches!(
                sample_head(BTreeMap::from([(
                    "content-length".to_owned(),
                    bad.to_owned(),
                )]))
                .check_content_length(2_048),
                Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
            ),
            "expected malformed Content-Length {bad:?} to fail closed"
        );
    }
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
            if tx
                .send(Ok(PinnedHttpStreamFrame::Chunk(vec![b'z'; 1_024])))
                .await
                .is_err()
            {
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
    assert_eq!(writer.finish().await, Ok(true));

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
    assert_eq!(writer.expected_content_length(), Some(2_048));
    assert_eq!(stream.body().expected_content_length(), Some(2_048));
    let producer = tokio::spawn(async move {
        assert_eq!(writer.send_chunk(&[b'a'; 1_024]).await, Ok(true));
        assert_eq!(writer.send_chunk(&[b'b'; 1_024]).await, Ok(true));
        assert_eq!(writer.finish().await, Ok(true));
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

    // Zero cap accepts empty body with explicit finish() and rejects any non-empty chunk.
    let (zero_writer, zero_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 0, 1);
    assert_eq!(zero_writer.finish().await, Ok(true));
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
    assert_eq!(zero_writer_err.finish().await, Ok(false));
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

#[tokio::test]
async fn pinned_body_writer_does_not_inflate_bytes_sent_when_closed_under_backpressure() {
    let (mut writer, mut stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 100, 1);

    // Fill the single-slot channel buffer.
    assert_eq!(writer.send_chunk(b"abcd").await, Ok(true));
    assert_eq!(writer.bytes_sent(), 4);

    // Second send blocks awaiting channel capacity via reserve().
    let sender_task = tokio::spawn(async move {
        let res = writer.send_chunk(b"12345678").await;
        (res, writer.bytes_sent(), writer.is_closed())
    });
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(10)).await;

    stream.close();
    let (res, bytes_sent, is_closed) = sender_task.await.unwrap();
    assert_eq!(res, Ok(false));
    assert_eq!(bytes_sent, 4);
    assert!(is_closed);
}

#[tokio::test]
async fn collect_bounded_rejects_zero_deadline_on_ready_chunks_and_halts_trickle_dos() {
    // 1. Pre-queued ready chunk must not bypass a zero/expired deadline.
    let (mut ready_writer, ready_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 2_048, 2);
    assert_eq!(ready_writer.send_chunk(b"already-queued").await, Ok(true));
    let zero_err = ready_stream
        .collect_bounded(2_048, Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(zero_err, PinnedHttpStreamError::TimedOut(_)));
    assert!(ready_writer.is_closed());

    // 2. Hostile ready empty chunks on a raw channel must not bypass a zero/expired deadline.
    let (empty_tx, empty_rx) = mpsc::channel(4);
    empty_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(Vec::new())))
        .await
        .unwrap();
    empty_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(Vec::new())))
        .await
        .unwrap();
    let empty_stream = PinnedHttpResponseStream::new(sample_head(BTreeMap::new()), 2_048, empty_rx);
    let empty_err = empty_stream
        .collect_bounded(2_048, Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(empty_err, PinnedHttpStreamError::TimedOut(_)));
    assert!(empty_tx.is_closed());

    // 3. Trickle-DoS: steady small chunks faster than the total timeout must still hit the
    //    single absolute deadline (never resetting per chunk) and wake writer.closed().
    let sent = Arc::new(AtomicUsize::new(0));
    let sent_bg = Arc::clone(&sent);
    let (mut trickle_writer, trickle_stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 2_048, 1);
    let producer = tokio::spawn(async move {
        for _ in 0..30 {
            tokio::select! {
                () = trickle_writer.closed() => break,
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            match trickle_writer.send_chunk(b"tiny").await {
                Ok(true) => {
                    sent_bg.fetch_add(1, Ordering::SeqCst);
                }
                Ok(false) | Err(_) => break,
            }
        }
    });

    let trickle_err = trickle_stream
        .collect_bounded(2_048, Duration::from_millis(45))
        .await
        .unwrap_err();
    assert!(matches!(trickle_err, PinnedHttpStreamError::TimedOut(_)));
    producer.await.unwrap();
    let sent_count = sent.load(Ordering::SeqCst);
    assert!(
        sent_count < 30,
        "trickle-DoS producer should abort well before 30 chunks (sent {sent_count})"
    );
}

#[tokio::test]
async fn tighten_limit_below_bytes_read_drops_channel_immediately_and_fails_next_chunk() {
    let (mut writer, stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 4_096, 2);
    let (_head, mut body) = stream.into_parts();

    assert_eq!(writer.send_chunk(&[b'a'; 1_000]).await, Ok(true));
    let first = body.next_chunk().await.unwrap().unwrap();
    assert_eq!(first.len(), 1_000);
    assert_eq!(body.bytes_read(), 1_000);

    let close_watch = tokio::spawn(async move {
        tokio::select! {
            () = writer.closed() => true,
            () = tokio::time::sleep(Duration::from_secs(5)) => false,
        }
    });

    // Tightening below bytes_read drops the receiver immediately, before next_chunk() is called.
    body.tighten_limit(500);
    assert!(close_watch.await.unwrap());

    // Further tightening stays monotonic and never weakens on a looser limit.
    body.tighten_limit(250);
    body.tighten_limit(800);
    assert_eq!(body.max_response_bytes(), 250);

    assert_eq!(
        body.next_chunk().await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 250,
            observed_bytes: Some(1_000),
        })
    );
    assert_eq!(body.next_chunk().await, Ok(None));
}

#[tokio::test]
async fn explicit_finish_delivers_clean_eof_and_drops_receiver_immediately() {
    // 1. Writer explicit finish() without Content-Length succeeds cleanly on incremental reads.
    let (mut writer, mut stream) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 1_024, 4);
    assert_eq!(writer.send_chunk(b"hello ").await, Ok(true));
    assert_eq!(writer.send_chunk(b"world").await, Ok(true));
    assert_eq!(writer.finish().await, Ok(true));

    assert_eq!(
        stream.body_mut().next_chunk().await,
        Ok(Some(b"hello ".to_vec()))
    );
    assert_eq!(
        stream.body_mut().next_chunk().await,
        Ok(Some(b"world".to_vec()))
    );
    assert_eq!(stream.body().bytes_read(), 11);
    assert_eq!(stream.body_mut().next_chunk().await, Ok(None));
    // Subsequent calls after confirmed End remain cleanly at EOF.
    assert_eq!(stream.body_mut().next_chunk().await, Ok(None));

    // 2. Raw End frame drops the underlying receiver immediately so trailing frames fail closed.
    let (tx, rx) = mpsc::channel(4);
    let head = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "5".to_owned(),
    )]));
    let mut raw_stream = PinnedHttpResponseStream::new(head, 1_024, rx);
    tx.send(Ok(PinnedHttpStreamFrame::Chunk(b"12345".to_vec())))
        .await
        .unwrap();
    tx.send(Ok(PinnedHttpStreamFrame::End)).await.unwrap();
    tx.send(Ok(PinnedHttpStreamFrame::Chunk(b"trailing".to_vec())))
        .await
        .unwrap();

    assert_eq!(
        raw_stream.body_mut().next_chunk().await,
        Ok(Some(b"12345".to_vec()))
    );
    assert_eq!(raw_stream.body_mut().next_chunk().await, Ok(None));
    assert!(tx.is_closed());
    assert_eq!(raw_stream.body_mut().next_chunk().await, Ok(None));

    // 3. Consumer-closed stream causes writer.finish() to return Ok(false) without erroring.
    let (closed_writer, mut closed_stream) = PinnedHttpResponseStream::channel(
        sample_head(BTreeMap::from([(
            "Content-Length".to_owned(),
            "100".to_owned(),
        )])),
        1_024,
        2,
    );
    closed_stream.close();
    assert_eq!(closed_writer.finish().await, Ok(false));
}

#[tokio::test]
async fn premature_writer_drop_without_finish_maps_to_connection_lost() {
    // 1. Drop before any chunks with no Content-Length -> ConnectionLost.
    let (writer_empty, mut stream_empty) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 1_024, 2);
    drop(writer_empty);
    assert!(matches!(
        stream_empty.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert_eq!(stream_empty.body_mut().next_chunk().await, Ok(None));

    // 2. Drop after a prefix (simulating producer cancellation/abort) -> never truncated Ok.
    let (mut writer_prefix, mut stream_prefix) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 1_024, 4);
    assert_eq!(writer_prefix.send_chunk(b"partial-prefix").await, Ok(true));
    drop(writer_prefix);
    assert_eq!(
        stream_prefix.body_mut().next_chunk().await,
        Ok(Some(b"partial-prefix".to_vec()))
    );
    assert!(matches!(
        stream_prefix.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 3. collect_bounded discards prefix and surfaces ConnectionLost on producer abort/panic.
    let (mut writer_abort, stream_abort) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 1_024, 4);
    let aborted_producer = tokio::spawn(async move {
        assert_eq!(writer_abort.send_chunk(b"chunk-1").await, Ok(true));
        panic!("simulated upstream producer panic before End");
    });
    assert!(aborted_producer.await.is_err());
    assert!(matches!(
        stream_abort
            .collect_bounded(1_024, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 4. Even when bytes_sent == declared Content-Length, dropping without finish() fails closed!
    let head_exact = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "5".to_owned(),
    )]));
    let (mut writer_exact, stream_exact) = PinnedHttpResponseStream::channel(head_exact, 1_024, 4);
    assert_eq!(writer_exact.send_chunk(b"12345").await, Ok(true));
    drop(writer_exact);
    assert!(matches!(
        stream_exact
            .collect_bounded(1_024, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 5. Premature consumer close followed by collect_bounded also fails closed (never empty Ok).
    let (_writer_manual, mut stream_manual) =
        PinnedHttpResponseStream::channel(sample_head(BTreeMap::new()), 1_024, 2);
    stream_manual.close();
    assert!(matches!(
        stream_manual
            .collect_bounded(1_024, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
}

#[tokio::test]
async fn content_length_underflow_is_rejected_by_writer_and_consumer() {
    // 1. Writer finish() rejects partial underflow and forwards ConnectionLost to consumer.
    let head_ten = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "10".to_owned(),
    )]));
    let (mut writer_partial, stream_partial) =
        PinnedHttpResponseStream::channel(head_ten.clone(), 1_024, 4);
    assert_eq!(writer_partial.send_chunk(b"12345").await, Ok(true));
    assert!(matches!(
        writer_partial.finish().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        stream_partial
            .collect_bounded(1_024, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 2. Writer finish() rejects zero-byte underflow when Content-Length > 0.
    let (writer_zero, mut stream_zero) =
        PinnedHttpResponseStream::channel(head_ten.clone(), 1_024, 4);
    assert!(matches!(
        writer_zero.finish().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        stream_zero.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 3. Defense in depth: raw channel sending End after fewer bytes than declared fails closed.
    let (raw_tx, raw_rx) = mpsc::channel(4);
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"1234".to_vec())))
        .await
        .unwrap();
    raw_tx.send(Ok(PinnedHttpStreamFrame::End)).await.unwrap();
    let mut raw_stream = PinnedHttpResponseStream::new(head_ten.clone(), 1_024, raw_rx);
    assert_eq!(
        raw_stream.body_mut().next_chunk().await,
        Ok(Some(b"1234".to_vec()))
    );
    assert!(matches!(
        raw_stream.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(raw_tx.is_closed());

    // 4. Defense in depth: raw channel sending immediate End with 0 bytes when Content-Length > 0.
    let (raw_zero_tx, raw_zero_rx) = mpsc::channel(2);
    raw_zero_tx
        .send(Ok(PinnedHttpStreamFrame::End))
        .await
        .unwrap();
    let raw_zero_stream = PinnedHttpResponseStream::new(head_ten, 1_024, raw_zero_rx);
    assert!(matches!(
        raw_zero_stream
            .collect_bounded(1_024, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
}

#[tokio::test]
async fn content_length_overflow_is_rejected_during_streaming_with_cap_precedence() {
    let head_ten = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "10".to_owned(),
    )]));

    // 1. Source writer rejects chunk pushing bytes beyond declared Content-Length within cap,
    //    without inflating bytes_sent, and forwards ConnectionLost to consumer.
    let (mut writer, mut stream) = PinnedHttpResponseStream::channel(head_ten.clone(), 1_024, 4);
    assert_eq!(writer.send_chunk(b"123456").await, Ok(true));
    assert_eq!(writer.bytes_sent(), 6);
    assert!(matches!(
        writer.send_chunk(b"78901").await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert_eq!(writer.bytes_sent(), 6);
    assert!(writer.is_closed());
    assert_eq!(writer.finish().await, Ok(false));

    assert_eq!(
        stream.body_mut().next_chunk().await,
        Ok(Some(b"123456".to_vec()))
    );
    assert!(matches!(
        stream.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert_eq!(stream.body().bytes_read(), 6);

    // 2. Consumer defense in depth: raw channel exceeding declared Content-Length fails
    //    IMMEDIATELY during streaming (before reading End) and drops the receiver.
    let (raw_tx, raw_rx) = mpsc::channel(4);
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"123456".to_vec())))
        .await
        .unwrap();
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"78901".to_vec())))
        .await
        .unwrap();
    raw_tx.send(Ok(PinnedHttpStreamFrame::End)).await.unwrap();
    let mut raw_stream = PinnedHttpResponseStream::new(head_ten.clone(), 1_024, raw_rx);
    assert_eq!(
        raw_stream.body_mut().next_chunk().await,
        Ok(Some(b"123456".to_vec()))
    );
    assert!(matches!(
        raw_stream.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(raw_tx.is_closed());
    assert_eq!(raw_stream.body().bytes_read(), 6);

    // 3. ResponseTooLarge precedence: when a chunk exceeds BOTH Content-Length AND
    //    max_response_bytes, ResponseTooLarge is surfaced by both writer and consumer.
    let (mut capped_writer, capped_stream) =
        PinnedHttpResponseStream::channel(head_ten.clone(), 10, 4);
    assert_eq!(capped_writer.send_chunk(b"1234567890").await, Ok(true));
    assert_eq!(
        capped_writer.send_chunk(b"!").await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 10,
            observed_bytes: Some(11),
        })
    );
    assert_eq!(
        capped_stream
            .collect_bounded(10, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 10,
            observed_bytes: Some(11),
        })
    );

    let (cap_raw_tx, cap_raw_rx) = mpsc::channel(4);
    cap_raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"12345678901".to_vec())))
        .await
        .unwrap();
    let cap_raw_stream = PinnedHttpResponseStream::new(head_ten, 10, cap_raw_rx);
    assert_eq!(
        cap_raw_stream
            .collect_bounded(10, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 10,
            observed_bytes: Some(11),
        })
    );
}

#[tokio::test]
async fn empty_body_content_length_zero_enforces_finish_and_rejects_bytes_or_drop() {
    let head_zero = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "0".to_owned(),
    )]));

    // 1. Clean empty body with Content-Length: 0 and explicit finish() succeeds for cap > 0 and cap == 0.
    for cap in [0, 2_048] {
        let (mut writer, stream) = PinnedHttpResponseStream::channel(head_zero.clone(), cap, 2);
        assert_eq!(writer.expected_content_length(), Some(0));
        assert_eq!(writer.send_chunk(b"").await, Ok(true));
        assert_eq!(writer.finish().await, Ok(true));
        let resp = stream
            .collect_bounded(cap, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp.body, Vec::<u8>::new());
    }

    // 2. Premature writer drop with Content-Length: 0 without finish() still fails closed.
    for cap in [0, 2_048] {
        let (writer, stream) = PinnedHttpResponseStream::channel(head_zero.clone(), cap, 2);
        drop(writer);
        assert!(matches!(
            stream.collect_bounded(cap, Duration::from_secs(5)).await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
    }

    // 3. Any non-empty chunk with Content-Length: 0 and cap > 0 fails with ConnectionLost.
    let (mut writer_over, stream_over) =
        PinnedHttpResponseStream::channel(head_zero.clone(), 2_048, 2);
    assert!(matches!(
        writer_over.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        stream_over
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    let (raw_tx, raw_rx) = mpsc::channel(2);
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"x".to_vec())))
        .await
        .unwrap();
    let raw_over = PinnedHttpResponseStream::new(head_zero.clone(), 2_048, raw_rx);
    assert!(matches!(
        raw_over
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(raw_tx.is_closed());

    // 4. Non-empty chunk with Content-Length: 0 and cap == 0 preserves ResponseTooLarge precedence.
    let (mut writer_zero_cap, stream_zero_cap) = PinnedHttpResponseStream::channel(head_zero, 0, 2);
    assert_eq!(
        writer_zero_cap.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );
    assert_eq!(
        stream_zero_cap
            .collect_bounded(0, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );
}

#[tokio::test]
async fn response_stream_and_body_stream_enforce_content_length_on_init_and_tighten() {
    // 1. Malformed Content-Length fails closed immediately on channel/new even via next_chunk().
    let bad_head = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "not-a-number".to_owned(),
    )]));
    let (bad_writer, mut bad_stream) = PinnedHttpResponseStream::channel(bad_head, 2_048, 2);
    assert!(bad_writer.is_closed());
    assert!(matches!(
        bad_stream.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 2. Tightening limit below declared Content-Length drops channel immediately before reads.
    let head_500 = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "500".to_owned(),
    )]));
    let (writer_500, stream_500) = PinnedHttpResponseStream::channel(head_500, 2_048, 2);
    let (_head, mut body_500) = stream_500.into_parts();
    let close_watch = tokio::spawn(async move {
        tokio::select! {
            () = writer_500.closed() => true,
            () = tokio::time::sleep(Duration::from_secs(5)) => false,
        }
    });
    body_500.tighten_limit(100);
    assert!(close_watch.await.unwrap());
    assert_eq!(
        body_500.next_chunk().await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 100,
            observed_bytes: Some(500),
        })
    );

    // 3. Standalone PinnedHttpBodyStream::with_expected_content_length enforces exact length
    //    and immediate cap check.
    let (tx_over_cap, rx_over_cap) = mpsc::channel(2);
    let mut body_over_cap =
        PinnedHttpBodyStream::new(10, rx_over_cap).with_expected_content_length(25);
    assert!(tx_over_cap.is_closed());
    assert_eq!(
        body_over_cap.next_chunk().await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 10,
            observed_bytes: Some(25),
        })
    );

    let (tx_standalone, rx_standalone) = mpsc::channel(4);
    tx_standalone
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"abc".to_vec())))
        .await
        .unwrap();
    tx_standalone
        .send(Ok(PinnedHttpStreamFrame::End))
        .await
        .unwrap();
    let body_standalone =
        PinnedHttpBodyStream::new(100, rx_standalone).with_expected_content_length(3);
    assert_eq!(
        body_standalone
            .collect_bounded(100, Duration::from_secs(5))
            .await
            .unwrap(),
        b"abc".to_vec()
    );

    // 4. Direct PinnedHttpResponseStream::new drops the raw channel receiver immediately
    //    (tx.is_closed() == true) on oversized, malformed, or conflicting Content-Length.
    let (over_tx, over_rx) = mpsc::channel(2);
    let mut over_stream = PinnedHttpResponseStream::new(
        sample_head(BTreeMap::from([(
            "Content-Length".to_owned(),
            "99999999".to_owned(),
        )])),
        2_048,
        over_rx,
    );
    assert!(over_tx.is_closed());
    assert_eq!(
        over_stream.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 2_048,
            observed_bytes: Some(99_999_999),
        })
    );

    for bad_val in ["not-a-number", "10, 20"] {
        let (bad_tx, bad_rx) = mpsc::channel(2);
        let mut raw_bad = PinnedHttpResponseStream::new(
            sample_head(BTreeMap::from([(
                "Content-Length".to_owned(),
                bad_val.to_owned(),
            )])),
            2_048,
            bad_rx,
        );
        assert!(bad_tx.is_closed());
        assert!(matches!(
            raw_bad.body_mut().next_chunk().await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
    }
}

#[tokio::test]
async fn not_modified_304_allows_representation_content_length_and_enforces_empty_body() {
    // 1. 304 with valid Content-Length metadata, including identical duplicates, resolves to
    //    0 wire bytes even when the representation length exceeds the body byte cap.
    for (headers, cap) in [
        (
            BTreeMap::from([("Content-Length".to_owned(), "99999999".to_owned())]),
            2_048,
        ),
        (
            BTreeMap::from([("Content-Length".to_owned(), "99999999".to_owned())]),
            0,
        ),
        (
            BTreeMap::from([("Content-Length".to_owned(), " 512, 512\t".to_owned())]),
            2_048,
        ),
        (
            BTreeMap::from([
                ("Content-Length".to_owned(), "512".to_owned()),
                ("content-length".to_owned(), "\t512 ".to_owned()),
            ]),
            2_048,
        ),
    ] {
        let head = head_with_status(304, headers);
        assert_eq!(head.expected_body_length(cap, false), Ok(Some(0)));
        assert_eq!(head.check_content_length(cap), Ok(()));

        let (writer, stream) = PinnedHttpResponseStream::channel(head.clone(), cap, 2);
        assert_eq!(writer.expected_content_length(), Some(0));
        assert_eq!(stream.body().expected_content_length(), Some(0));
        assert_eq!(writer.finish().await, Ok(true));

        let resp = stream
            .collect_bounded(cap, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp.status, 304);
        assert_eq!(resp.headers, head.headers);
        assert_eq!(resp.body, Vec::<u8>::new());
    }

    // 2. 304 with malformed, conflicting, or u128-overflowing Content-Length fails closed upfront
    //    and immediately drops the channel receiver.
    for bad_cl in [
        "abc",
        "10, 20",
        "9999999999999999999999999999999999999999999999",
    ] {
        let head = head_with_status(
            304,
            BTreeMap::from([("Content-Length".to_owned(), bad_cl.to_owned())]),
        );
        assert!(matches!(
            head.check_content_length(2_048),
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
        let (tx, rx) = mpsc::channel(2);
        let mut stream = PinnedHttpResponseStream::new(head, 2_048, rx);
        assert!(tx.is_closed());
        assert!(matches!(
            stream.body_mut().next_chunk().await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
    }

    // 3. Stray body chunk on 304 fails closed (ConnectionLost when cap > 0, ResponseTooLarge when cap == 0).
    let head_304 = head_with_status(
        304,
        BTreeMap::from([("Content-Length".to_owned(), "99999999".to_owned())]),
    );
    let (mut writer_over, stream_over) =
        PinnedHttpResponseStream::channel(head_304.clone(), 2_048, 2);
    assert!(matches!(
        writer_over.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        stream_over
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    let (raw_tx, raw_rx) = mpsc::channel(2);
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"x".to_vec())))
        .await
        .unwrap();
    let raw_stream = PinnedHttpResponseStream::new(head_304.clone(), 2_048, raw_rx);
    assert!(matches!(
        raw_stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(raw_tx.is_closed());

    let (mut writer_zero_cap, stream_zero_cap) =
        PinnedHttpResponseStream::channel(head_304.clone(), 0, 2);
    assert_eq!(
        writer_zero_cap.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );
    assert_eq!(
        stream_zero_cap
            .collect_bounded(0, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );

    // 4. Premature drop on 304 without finish() still fails closed with ConnectionLost.
    let (dropped_writer, dropped_stream) = PinnedHttpResponseStream::channel(head_304, 2_048, 2);
    drop(dropped_writer);
    assert!(matches!(
        dropped_stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
}

#[tokio::test]
async fn informational_1xx_and_no_content_204_reject_any_content_length_and_body_bytes() {
    for status in [100_u16, 102, 199, 204] {
        // No Content-Length is the only valid header framing for 1xx/204.
        let bare_head = head_with_status(status, BTreeMap::new());
        assert_eq!(bare_head.expected_body_length(2_048, false), Ok(Some(0)));
        assert_eq!(bare_head.check_content_length(2_048), Ok(()));
        let (writer, stream) = PinnedHttpResponseStream::channel(bare_head.clone(), 2_048, 2);
        assert_eq!(writer.expected_content_length(), Some(0));
        assert_eq!(writer.finish().await, Ok(true));
        let resp = stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp.status, status);
        assert_eq!(resp.body, Vec::<u8>::new());

        // RFC 9110 §8.6 forbids the field itself, including zero, duplicate, and malformed values.
        for headers in [
            BTreeMap::from([("Content-Length".to_owned(), "0".to_owned())]),
            BTreeMap::from([("content-length".to_owned(), " 0, 0 ".to_owned())]),
            BTreeMap::from([
                ("Content-Length".to_owned(), "0".to_owned()),
                ("content-length".to_owned(), "0".to_owned()),
            ]),
            BTreeMap::from([("Content-Length".to_owned(), "1".to_owned())]),
            BTreeMap::from([("Content-Length".to_owned(), "abc".to_owned())]),
            BTreeMap::from([(
                "Content-Length".to_owned(),
                "9999999999999999999999999999999999999999999999".to_owned(),
            )]),
        ] {
            let forbidden_head = head_with_status(status, headers);
            assert!(matches!(
                forbidden_head.expected_body_length(2_048, false),
                Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
            ));
            assert!(matches!(
                forbidden_head.check_content_length(2_048),
                Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
            ));
            let (forbidden_writer, mut forbidden_stream) =
                PinnedHttpResponseStream::channel(forbidden_head, 2_048, 2);
            assert!(forbidden_writer.is_closed());
            assert!(matches!(
                forbidden_stream.body_mut().next_chunk().await,
                Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
            ));
        }

        // A stray body is rejected by both the source writer and raw-channel defense in depth.
        let (mut writer_stray, stream_stray) =
            PinnedHttpResponseStream::channel(bare_head.clone(), 2_048, 2);
        assert!(matches!(
            writer_stray.send_chunk(b"body").await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
        assert!(matches!(
            stream_stray
                .collect_bounded(2_048, Duration::from_secs(5))
                .await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));

        let (raw_tx, raw_rx) = mpsc::channel(2);
        raw_tx
            .send(Ok(PinnedHttpStreamFrame::Chunk(b"body".to_vec())))
            .await
            .unwrap();
        let raw_stray = PinnedHttpResponseStream::new(bare_head.clone(), 2_048, raw_rx);
        assert!(matches!(
            raw_stray
                .collect_bounded(2_048, Duration::from_secs(5))
                .await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
        assert!(raw_tx.is_closed());

        // Bodyless framing still requires explicit End; producer drop is ConnectionLost.
        let (dropped_writer, dropped_stream) =
            PinnedHttpResponseStream::channel(bare_head, 2_048, 2);
        drop(dropped_writer);
        assert!(matches!(
            dropped_stream
                .collect_bounded(2_048, Duration::from_secs(5))
                .await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
    }
}

#[tokio::test]
async fn reset_content_205_allows_only_zero_length_framing_and_forbids_body_bytes() {
    // 205 permits no content. Absent and valid zero Content-Length framing complete only on End.
    for headers in [
        BTreeMap::new(),
        BTreeMap::from([("Content-Length".to_owned(), "0".to_owned())]),
        BTreeMap::from([("content-length".to_owned(), " 0, 0 ".to_owned())]),
        BTreeMap::from([
            ("Content-Length".to_owned(), "0".to_owned()),
            ("content-length".to_owned(), "\t0 ".to_owned()),
        ]),
    ] {
        let head = head_with_status(205, headers);
        assert_eq!(head.expected_body_length(2_048, false), Ok(Some(0)));
        assert_eq!(head.check_content_length(2_048), Ok(()));
        let (writer, stream) = PinnedHttpResponseStream::channel(head, 2_048, 2);
        assert_eq!(writer.expected_content_length(), Some(0));
        assert_eq!(writer.finish().await, Ok(true));
        let resp = stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp.status, 205);
        assert_eq!(resp.body, Vec::<u8>::new());
    }

    // Non-zero, conflicting, malformed, and overflowing lengths fail closed before body reads.
    for bad_cl in [
        "1",
        "0, 1",
        "abc",
        "9999999999999999999999999999999999999999999999",
    ] {
        let bad_head = head_with_status(
            205,
            BTreeMap::from([("Content-Length".to_owned(), bad_cl.to_owned())]),
        );
        assert!(matches!(
            bad_head.check_content_length(2_048),
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
        let (bad_writer, mut bad_stream) = PinnedHttpResponseStream::channel(bad_head, 2_048, 2);
        assert!(bad_writer.is_closed());
        assert!(matches!(
            bad_stream.body_mut().next_chunk().await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
    }

    let bare_head = head_with_status(205, BTreeMap::new());
    let (mut writer_stray, stream_stray) =
        PinnedHttpResponseStream::channel(bare_head.clone(), 2_048, 2);
    assert!(matches!(
        writer_stray.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        stream_stray
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    let (raw_tx, raw_rx) = mpsc::channel(2);
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"x".to_vec())))
        .await
        .unwrap();
    let raw_stream = PinnedHttpResponseStream::new(bare_head.clone(), 2_048, raw_rx);
    assert!(matches!(
        raw_stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(raw_tx.is_closed());

    let (dropped_writer, dropped_stream) = PinnedHttpResponseStream::channel(bare_head, 2_048, 2);
    drop(dropped_writer);
    assert!(matches!(
        dropped_stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
}

#[tokio::test]
async fn head_without_body_preserves_content_length_metadata_and_enforces_empty_wire_body() {
    let head_ok = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "99999999, 99999999".to_owned(),
    )]));

    // 1. channel_without_body preserves valid Content-Length > cap even when collect_bounded
    //    tightens the limit (including down to 0).
    for collect_cap in [2_048, 100, 0] {
        let (writer, stream) =
            PinnedHttpResponseStream::channel_without_body(head_ok.clone(), 2_048, 2);
        assert_eq!(writer.expected_content_length(), Some(0));
        assert_eq!(stream.body().expected_content_length(), Some(0));
        assert_eq!(writer.finish().await, Ok(true));

        let resp = stream
            .collect_bounded(collect_cap, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.headers, head_ok.headers);
        assert_eq!(resp.body, Vec::<u8>::new());
    }

    // 2. new_without_body with valid Content-Length > cap succeeds on explicit End frame.
    let (ok_tx, ok_rx) = mpsc::channel(2);
    ok_tx.send(Ok(PinnedHttpStreamFrame::End)).await.unwrap();
    let ok_stream = PinnedHttpResponseStream::new_without_body(head_ok.clone(), 512, ok_rx);
    let ok_resp = ok_stream
        .collect_bounded(64, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(ok_resp.body, Vec::<u8>::new());
    assert_eq!(ok_resp.headers, head_ok.headers);

    // 3. Malformed, conflicting, or u128-overflow Content-Length on HEAD fails closed upfront
    //    and drops the receiver immediately.
    for bad_cl in [
        "bad",
        "10, 20",
        "9999999999999999999999999999999999999999999999",
    ] {
        let bad_head = sample_head(BTreeMap::from([(
            "Content-Length".to_owned(),
            bad_cl.to_owned(),
        )]));
        let (tx, rx) = mpsc::channel(2);
        let mut stream = PinnedHttpResponseStream::new_without_body(bad_head, 2_048, rx);
        assert!(tx.is_closed());
        assert!(matches!(
            stream.body_mut().next_chunk().await,
            Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
        ));
    }

    // 4. HEAD with 204 + non-zero Content-Length still fails closed per RFC 9110 §8.6.
    let (tx_204, rx_204) = mpsc::channel(2);
    let mut stream_204 = PinnedHttpResponseStream::new_without_body(
        head_with_status(
            204,
            BTreeMap::from([("Content-Length".to_owned(), "5".to_owned())]),
        ),
        2_048,
        rx_204,
    );
    assert!(tx_204.is_closed());
    assert!(matches!(
        stream_204.body_mut().next_chunk().await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    // 5. Stray body chunk on HEAD fails closed (ConnectionLost for cap > 0, ResponseTooLarge for cap == 0).
    let (mut writer_stray, stream_stray) =
        PinnedHttpResponseStream::channel_without_body(head_ok.clone(), 2_048, 2);
    assert!(matches!(
        writer_stray.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(matches!(
        stream_stray
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    let (raw_tx, raw_rx) = mpsc::channel(2);
    raw_tx
        .send(Ok(PinnedHttpStreamFrame::Chunk(b"x".to_vec())))
        .await
        .unwrap();
    let raw_stream = PinnedHttpResponseStream::new_without_body(head_ok.clone(), 2_048, raw_rx);
    assert!(matches!(
        raw_stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
    assert!(raw_tx.is_closed());

    let (mut writer_zero, stream_zero) =
        PinnedHttpResponseStream::channel_without_body(head_ok.clone(), 0, 2);
    assert_eq!(
        writer_zero.send_chunk(b"x").await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );
    assert_eq!(
        stream_zero.collect_bounded(0, Duration::from_secs(5)).await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 0,
            observed_bytes: Some(1),
        })
    );

    // 6. Premature writer drop on HEAD fails closed with ConnectionLost.
    let (dropped_writer, dropped_stream) =
        PinnedHttpResponseStream::channel_without_body(head_ok, 2_048, 2);
    drop(dropped_writer);
    assert!(matches!(
        dropped_stream
            .collect_bounded(2_048, Duration::from_secs(5))
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
}

#[tokio::test]
async fn rejected_error_preserved_on_tightened_collect_and_completed_stream_edge_cases() {
    async fn make_completed_five_bytes() -> PinnedHttpBodyStream {
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(PinnedHttpStreamFrame::Chunk(b"12345".to_vec())))
            .await
            .unwrap();
        tx.send(Ok(PinnedHttpStreamFrame::End)).await.unwrap();
        let mut body = PinnedHttpBodyStream::new(100, rx);
        assert_eq!(body.next_chunk().await, Ok(Some(b"12345".to_vec())));
        assert_eq!(body.next_chunk().await, Ok(None));
        body
    }

    // 1. PinnedHttpResponseStream::rejected preserves its explicit error when collect_bounded
    //    tightens max_response_bytes below head's Content-Length (matching next_chunk()).
    let head_500 = sample_head(BTreeMap::from([(
        "Content-Length".to_owned(),
        "500".to_owned(),
    )]));
    let rejected_denied = PinnedHttpResponseStream::rejected(
        head_500.clone(),
        1_024,
        PinnedHttpStreamError::Sdk(SdkError::CapabilityDenied("denied".into())),
    );
    assert_eq!(
        rejected_denied
            .collect_bounded(100, Duration::from_secs(5))
            .await
            .unwrap_err(),
        PinnedHttpStreamError::Sdk(SdkError::CapabilityDenied("denied".into()))
    );

    let rejected_large = PinnedHttpResponseStream::rejected(
        head_500,
        1_024,
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 1_024,
            observed_bytes: Some(4_096),
        },
    );
    assert_eq!(
        rejected_large
            .collect_bounded(256, Duration::from_secs(5))
            .await
            .unwrap_err(),
        PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 256,
            observed_bytes: Some(4_096),
        }
    );

    // 2. Already-Completed stream does not spuriously TimedOut on Duration::ZERO, and
    //    with_expected_content_length still validates Completed streams for cap, underflow,
    //    and overflow.
    let completed_ok = make_completed_five_bytes()
        .await
        .with_expected_content_length(5);
    assert_eq!(
        completed_ok.collect_bounded(100, Duration::ZERO).await,
        Ok(Vec::new())
    );

    let completed_over_cap = make_completed_five_bytes()
        .await
        .with_expected_content_length(200);
    assert_eq!(
        completed_over_cap
            .collect_bounded(100, Duration::ZERO)
            .await,
        Err(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: 100,
            observed_bytes: Some(200),
        })
    );

    let completed_underflow = make_completed_five_bytes()
        .await
        .with_expected_content_length(10);
    assert!(matches!(
        completed_underflow
            .collect_bounded(100, Duration::ZERO)
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));

    let completed_overflow = make_completed_five_bytes()
        .await
        .with_expected_content_length(3);
    assert!(matches!(
        completed_overflow
            .collect_bounded(100, Duration::ZERO)
            .await,
        Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))
    ));
}
