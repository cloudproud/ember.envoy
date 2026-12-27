//! What leaves for Ember, opened with a synthetic sealing key: requests and spans go through the whole of ember-envoy
//! to a local edge API, so these tests see what the platform could open, not what a helper returns.

use std::io::Read as _;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::ExternalProcessorServer;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::TraceServiceServer;
use opentelemetry_proto::tonic::common::v1::any_value;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, Span, span::SpanKind};
use prost::Message;
use sha2::Sha256;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::processor::{Processor, Routes};
use crate::spans::Spans;

/// The parts of docs/contract.md's messages these tests read or write.
pub mod pb {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct InstanceRegistered {
        #[prost(string, tag = "1")]
        pub id: String,
        #[prost(string, tag = "2")]
        pub node_id: String,
        #[prost(bytes = "vec", tag = "3")]
        pub hash_key: Vec<u8>,
        #[prost(string, tag = "4")]
        pub sealing_public_key: String,
        #[prost(uint32, tag = "5")]
        pub key_version: u32,
    }

    /// Only what opening needs; the rest is skipped.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SealedBatch {
        #[prost(bytes = "vec", tag = "8")]
        pub seal_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "10")]
        pub wrapped_key: Vec<u8>,
        #[prost(message, repeated, tag = "11")]
        pub events: Vec<SealedEvent>,
        #[prost(message, repeated, tag = "12")]
        pub spans: Vec<SealedSpan>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SealedEvent {
        #[prost(uint32, tag = "1")]
        pub ordinal: u32,
        #[prost(bytes = "vec", tag = "4")]
        pub sealed: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SealedSpan {
        #[prost(uint32, tag = "1")]
        pub ordinal: u32,
        #[prost(bytes = "vec", tag = "5")]
        pub sealed: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Event {
        #[prost(string, tag = "1")]
        pub id: String,
        #[prost(int64, tag = "2")]
        pub ts: i64,
        #[prost(string, tag = "6")]
        pub source: String,
        #[prost(bool, tag = "8")]
        pub unmatched: bool,
        #[prost(message, repeated, tag = "9")]
        pub parts: Vec<Part>,
        #[prost(string, tag = "10")]
        pub client_address: String,
        #[prost(message, repeated, tag = "19")]
        pub operation: Vec<KeyValue>,
        #[prost(message, repeated, tag = "21")]
        pub fingerprint: Vec<KeyValue>,
        #[prost(uint64, tag = "22")]
        pub duration_us: u64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Part {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(bool, tag = "2")]
        pub source_wide: bool,
        #[prost(int32, tag = "3")]
        pub encoding: i32,
        #[prost(int32, tag = "8")]
        pub origin: i32,
        #[prost(message, repeated, tag = "4")]
        pub pairs: Vec<KeyValue>,
        #[prost(bytes = "vec", tag = "5")]
        pub data: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct KeyValue {
        #[prost(string, tag = "1")]
        pub key: String,
        #[prost(string, tag = "2")]
        pub value: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ConnectionKey {
        #[prost(string, tag = "1")]
        pub platform_url: String,
        #[prost(bytes = "vec", tag = "2")]
        pub credential: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub enrollment_seed: Vec<u8>,
    }
}

const NODE: [u8; 16] = [1, 142, 138, 86, 69, 221, 120, 225, 177, 139, 195, 212, 21, 132, 199, 107];
const IDENTITY_KEY: &str = "0123456789abcdef0123456789abcdef";
/// printf %s address:127.0.0.1 | openssl dgst -sha256 -hmac 0123456789abcdef0123456789abcdef
const CLIENT: &str = "16bae1b63807a40a1fa91e0f4b681734e7a4f30f2d6188d53368fd990bb1562c";

/// The test tenant's sealing key: only tests that open evidence see the private half.
static SEALING_KEY: LazyLock<rsa::PrivateKey> =
    LazyLock::new(|| rsa::PrivateKey::new(&mut getrandom::SysRng, 3072).unwrap());

impl pb::Event {
    fn pairs(&self, part: &str) -> Vec<(&str, &str)> {
        let part = self.parts.iter().find(|p| p.name == part).unwrap();
        part.pairs.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect()
    }

    fn fingerprint(&self, key: &str) -> Option<&str> {
        self.fingerprint.iter().find(|p| p.key == key).map(|p| p.value.as_str())
    }
}

type Bodies = Arc<Mutex<Vec<Vec<u8>>>>;

async fn instances() -> (StatusCode, Vec<u8>) {
    use rsa::pkcs8::EncodePublicKey as _;
    let registered = pb::InstanceRegistered {
        id: "018e8a56-45dd-78e1-b18b-c3d41584c701".into(),
        node_id: "018e8a56-45dd-78e1-b18b-c3d41584c76b".into(),
        hash_key: vec![7; 32],
        sealing_public_key: SEALING_KEY.to_public_key().to_public_key_pem(rsa::pkcs8::LineEnding::LF).unwrap(),
        key_version: 1,
    };
    (StatusCode::CREATED, registered.encode_to_vec())
}

async fn capture(State(bodies): State<Bodies>, body: Bytes) -> StatusCode {
    bodies.lock().unwrap().push(body.to_vec());
    StatusCode::NO_CONTENT
}

async fn wait(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// ember-envoy as it runs, sending to a local edge API.
struct Running {
    ember: ember::Client,
    /// Where Envoy sends requests and spans.
    port: u16,
    bodies: Bodies,
}

impl Running {
    async fn start(routes: &str, redact: &str) -> Running {
        let bodies = Bodies::default();
        let app = axum::Router::new()
            .route("/v1/instances", axum::routing::post(instances))
            .route("/v1/capture", axum::routing::post(capture))
            .with_state(bodies.clone());
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = pb::ConnectionKey {
            platform_url: format!("http://{}", api.local_addr().unwrap()),
            credential: NODE.to_vec(),
            enrollment_seed: vec![9; 32],
        }.encode_to_vec();
        tokio::spawn(async move { axum::serve(api, app).await.unwrap() });
        let key = [key.as_slice(), &crc32fast::hash(&key).to_be_bytes()].concat();
        let key = ember::Key::parse(&format!("emberkey1_{}", URL_SAFE_NO_PAD.encode(key))).unwrap();
        let config = ember::Config::new("shop").key(key).redact(redact).identity_key(IDENTITY_KEY);
        let ember = ember::Client::new(config).unwrap();

        let spans = Spans::new(ember.clone());
        let processor = Processor {
            ember: ember.clone(), routes: Routes::parse(routes).unwrap(), ja4_header: Some("client-ja4".into()),
            spans: spans.clone(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tonic::transport::Server::builder()
            .add_service(ExternalProcessorServer::new(processor))
            .add_service(TraceServiceServer::new(spans));
        tokio::spawn(server.serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)));
        Running { ember, port, bodies }
    }

    /// The events and spans sent, once `items` requests and trace exports were, opened as the platform would (docs/contract.md, "Capture").
    async fn open(&self, items: u64) -> (Vec<pb::Event>, Vec<Span>) {
        wait("delivery", || self.ember.stats().sent >= items).await;
        let (mut events, mut spans) = (Vec::new(), Vec::new());
        for body in self.bodies.lock().unwrap().iter() {
            let mut raw = Vec::new();
            flate2::read::GzDecoder::new(body.as_slice()).read_to_end(&mut raw).unwrap();
            let batch = pb::SealedBatch::decode(raw.as_slice()).unwrap();
            let data_key = SEALING_KEY.decrypt(rsa::Oaep::<Sha256>::new(), &batch.wrapped_key).unwrap();
            let open = |ordinal: u32, sealed: &[u8]| {
                let ordinal = ordinal.to_be_bytes();
                let mut key = [0; 32];
                let info = [b"ember/v1/seal/item".as_slice(), &ordinal].concat();
                hkdf::Hkdf::<Sha256>::new(None, &data_key).expand(&info, &mut key).unwrap();
                let aad = [NODE.as_slice(), &batch.seal_id, &ordinal].concat();
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
                cipher.decrypt(&Default::default(), Payload { msg: sealed, aad: &aad }).unwrap()
            };
            events.extend(batch.events.iter().map(|e| pb::Event::decode(open(e.ordinal, &e.sealed).as_slice()).unwrap()));
            for span in &batch.spans {
                let group = ResourceSpans::decode(open(span.ordinal, &span.sealed).as_slice()).unwrap();
                spans.extend(group.scope_spans.into_iter().flat_map(|s| s.spans));
            }
        }
        (events, spans)
    }
}

/// How long the service takes to answer.
const ANSWER: Duration = Duration::from_millis(50);

/// A service that answers every request, and does not read it.
async fn service() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.read(&mut [0; 8192]).await;
                tokio::time::sleep(ANSWER).await;
                let _ = stream.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
            });
        }
    });
    port
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

fn attribute<'a>(span: &'a Span, key: &str) -> Option<&'a str> {
    match span.attributes.iter().find(|a| a.key == key)?.value.as_ref()?.value.as_ref()? {
        any_value::Value::StringValue(v) => Some(v),
        _ => None,
    }
}

/// Runs examples/envoy.yaml, changed by `edit`, in front of `service`. Returns the port it listens on.
async fn envoy(running: &Running, service: u16, edit: impl FnOnce(&str) -> String) -> (Container, u16) {
    let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let config = edit(include_str!("../examples/envoy.yaml"))
        .replace("address: 0.0.0.0, port_value: 8080", &format!("address: 127.0.0.1, port_value: {port}"))
        .replace("address: service, port_value: 8000", &format!("address: 127.0.0.1, port_value: {service}"))
        .replace("address: ember-envoy, port_value: 50051", &format!("address: 127.0.0.1, port_value: {}", running.port));
    let container = Container(format!("ember-envoy-test-{}-{port}", std::process::id()));
    let started = std::process::Command::new("docker")
        .args(["run", "-d", "--network", "host", "--name", &container.0, "envoyproxy/envoy:v1.36-latest"])
        // Tests run side by side, and Envoys on one host share a socket by this id.
        .args(["--base-id", &port.to_string(), "--config-yaml", &config])
        .output().unwrap();
    assert!(started.status.success(), "{}", String::from_utf8_lossy(&started.stderr));
    wait("Envoy", || std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()).await;
    (container, port)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker"]
async fn a_real_envoy() {
    let running = Running::start("/orders/{id}", "query.q, path.id, body.card.value").await;
    let service = service().await;
    let (_container, port) = envoy(&running, service, str::to_owned).await;
    let body = r#"{"card":{"value":"private-1"},"credential":{"value":"private-2"},"value":"blue"}"#;
    let request = format!(
        "POST /orders/private-3?q=private-4&session_id=private-5&limit=10 HTTP/1.1\r\nhost: shop.test\r\nx-api-key: private-6\r\n\
         accept-language: nl\r\nuser-agent: curl\r\naccept: a\r\ncache-control: no-cache\r\naccept-language: en\r\n\
         authorization: Bearer private-7\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
        body.len(),
    );
    // Envoy exports spans every 5 s, and only then do requests wait for theirs.
    for sent in [1, 3] {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
        running.open(sent).await;
        tokio::time::sleep(Duration::from_secs(if sent == 1 { 6 } else { 0 })).await;
    }
    let (events, spans) = running.open(3).await;

    // Nothing private is left in any form, and what no rule names stays.
    let sealed = format!("{events:?}{spans:?}");
    assert!(!sealed.contains("private-"), "{sealed}");
    assert_eq!(events.len(), 2);
    for event in &events {
        let operation: Vec<_> = event.operation.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect();
        assert_eq!(operation, [("method", "POST"), ("route", "/orders/{id}")]);
        assert_eq!(event.pairs("path"), [("id", "[redacted]")]);
        assert_eq!(event.pairs("query"), [("q", "[redacted]"), ("session_id", "[redacted]"), ("limit", "10")]);
        let headers = event.pairs("header");
        for header in [("authorization", "16"), ("x-api-key", "[redacted]"), ("x-forwarded-for", "[redacted]"),
            ("x-envoy-external-address", "[redacted]"), ("host", "shop.test")] {
            assert!(headers.contains(&header), "{header:?} in {headers:?}");
        }
        let body = &event.parts.iter().find(|p| p.name == "body").unwrap().data;
        let redacted = r#"{"card":{"value":"[redacted]"},"credential":{"value":"[redacted]"},"value":"blue"}"#;
        assert_eq!(std::str::from_utf8(body).unwrap(), redacted);
        assert_eq!(event.client_address, CLIENT);
        assert_eq!(event.fingerprint("http.headers"), Some("accept-language,user-agent,accept,cache-control"));
        // Without the wait for the span, which takes seconds.
        let duration = Duration::from_micros(event.duration_us);
        assert!((ANSWER..Duration::from_secs(2)).contains(&duration), "{duration:?}");
    }
    let server = spans.iter().find(|s| s.kind() == SpanKind::Server).unwrap();
    for (key, value) in [("http.route", "/orders/{id}"), ("http.url", "http://shop.test/orders/{id}"),
        ("network.peer.address", CLIENT), ("http.method", "POST"), ("http.status_code", "201")] {
        assert_eq!(attribute(server, key), Some(value), "{key}");
    }
    assert_eq!(attribute(server, "peer.address"), None);
    // The upstream span names the service's address, no client's.
    let upstream = spans.iter().find(|s| s.kind() == SpanKind::Client).unwrap();
    assert_eq!(attribute(upstream, "peer.address"), Some(format!("127.0.0.1:{service}").as_str()));
}

/// Runs openssl with `input` and returns what it prints.
fn openssl(args: &[&str], input: &str) -> String {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new("openssl").args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

/// Envoy's own digest counts, and what a client sends under the header's name never does.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and openssl"]
async fn the_tls_digest_is_envoys() {
    const FORGED: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    let head = format!("GET /a HTTP/1.1\r\nhost: localhost\r\nclient-ja4: ja4={FORGED}\r\naccept: a\r\nconnection: close\r\n\r\n");
    let uncomment = |yaml: &str| {
        yaml.replace("# listener_filters:", "listener_filters:")
            .replace("# early_header_mutation_extensions:", "early_header_mutation_extensions:")
    };
    let running = Running::start("*", "").await;
    let service = service().await;

    let (_plain, port) = envoy(&running, service, uncomment).await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap();
    let (events, _) = running.open(1).await;
    assert_eq!(events[0].fingerprint("tls.ja4"), None, "without TLS");
    assert_eq!(events[0].fingerprint("http.headers"), Some("accept"));

    // The key and its certificate, both in PEM.
    let pem = openssl(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "-"], "");
    let tls = format!(
        "filter_chains:\n        - transport_socket:\n            name: envoy.transport_sockets.tls\n            typed_config:\n              \
         \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n              \
         common_tls_context: {{ tls_certificates: [{{ certificate_chain: {{ inline_string: {pem:?} }}, private_key: {{ inline_string: {pem:?} }} }}] }}\n          filters:",
    );
    let (_tls, port) = envoy(&running, service, |yaml| {
        uncomment(yaml).replace("filter_chains:\n        - filters:", &tls)
    }).await;
    let address = format!("127.0.0.1:{port}");
    let client = ["s_client", "-quiet", "-connect", &address, "-servername", "localhost"];
    let answer = tokio::task::block_in_place(|| openssl(&client, &head));
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    let (events, _) = running.open(2).await;
    let event = events.iter().find(|e| e.fingerprint("tls.ja4").is_some()).expect("a digest");
    // TLS 1.3 over TCP to a named host.
    let digest = event.fingerprint("tls.ja4").unwrap();
    assert!(digest.starts_with("t13d") && digest.len() == FORGED.len() && digest != FORGED, "{digest}");
    assert_eq!(event.fingerprint("http.headers"), Some("accept"));
    assert!(!format!("{events:?}").contains(FORGED));
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_rules_send_nothing() {
    let running = Running::start("*", "query.q, !").await;
    let head = ember::RequestHead {
        method: "GET", path: "/a", query: Some("q=private"), authority: None, headers: std::iter::empty(),
        header_order: true, ja4: None, peer: None, route: None, body: false,
    };
    running.ember.begin(head).finish(200, 0);
    wait("the refusal", || running.ember.stats().unsent == 1).await;
    assert!(running.bodies.lock().unwrap().is_empty());
}
