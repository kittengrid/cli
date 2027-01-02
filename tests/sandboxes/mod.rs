use super::{Harness, run, token};
use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const PROJECT: &str = "proj12345678";
const COLLECTION: &str = "/api/v1/projects/proj12345678/sandboxes";
const MEMBER: &str = "/api/v1/projects/proj12345678/sandboxes/sand12345678";

fn row(status: &str) -> Value {
    json!({
        "id":"sand12345678", "project_id":PROJECT, "name":"dev", "status":status,
        "kitten_id":"node12345678", "kitten_name":"builder", "cpu":2, "memory_mib":2048
    })
}

fn app() -> Router {
    Router::new().route("/oauth/token", post(token))
}

#[tokio::test]
async fn ssh_requests_a_grant_for_the_resolved_id_without_exposing_credentials() {
    use ssh_key::{Algorithm, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr};
    let host = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let host_key = host.public_key().to_openssh().unwrap();
    let keys = Arc::new(std::sync::Mutex::new(Vec::new()));
    let received = keys.clone();
    let app = app()
        .route(MEMBER, get(|| async { Json(row("ready")) }))
        .route(
            "/api/v1/sandboxes/sand12345678/connections",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let keys = received.clone();
                let host_key = host_key.clone();
                async move {
                    assert_eq!(headers["authorization"], "Bearer second-secret");
                    assert_eq!(body.as_object().unwrap().len(), 1);
                    let key =
                        PublicKey::from_openssh(body["public_key"].as_str().unwrap()).unwrap();
                    assert_eq!(key.algorithm(), Algorithm::Ed25519);
                    let mut keys = keys.lock().unwrap();
                    assert!(!keys.contains(&key));
                    keys.push(key);
                    let mut response = json!({
                        "grant": format!("{}-secret", "a".repeat(36)),
                        "url": "wss://127.0.0.1:1/ssh",
                        "expires_at": "2099-01-01T00:00:00.123456Z",
                        "ssh_host_key": host_key
                    });
                    match keys.len() {
                        2 => response["url"] = json!("ws://connect.example.test/ssh"),
                        3 => response["expires_at"] = json!("2000-01-01T00:00:00Z"),
                        4 => response["ssh_host_key"] = json!("invalid-secret"),
                        _ => {}
                    }
                    (StatusCode::CREATED, Json(response))
                }
            }),
        );
    let h = Harness::new(app).await;
    h.login().await;
    for message in [
        "WSS handshake failed",
        "Invalid WSS endpoint",
        "SSH grant expired",
        "Invalid SSH connection response",
    ] {
        let mut cmd = h.cli(&[
            "sandbox",
            "exec",
            "sand12345678",
            "--project-id",
            PROJECT,
            "--",
            "uname",
        ]);
        let debug = message == "WSS handshake failed";
        if debug {
            cmd.env("KITTENGRID_LOG_LEVEL", "debug");
        }
        let output = run(&mut cmd, false).await;
        assert!(output.contains(message), "{output}");
        assert_eq!(output.contains("SSH timing:"), debug);
        if debug {
            assert!(output.contains("connection grant obtained and validated: +"));
            assert!(output.contains("ms total)"));
        }
    }
    let output = run(
        &mut h.cli(&["sandbox", "ssh", "sand12345678", "--project-id", PROJECT]),
        false,
    )
    .await;
    assert!(output.contains("Interactive SSH requires a terminal"));
    assert_eq!(keys.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn tunnel_waits_for_one_local_client_and_checks_the_pin_on_refresh() {
    use ssh_key::{Algorithm, HashAlg, PrivateKey, getrandom::SysRng, rand_core::UnwrapErr};
    use std::{process::Stdio, sync::atomic::AtomicUsize, time::Duration};
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    let host = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let fingerprint = host.public_key().fingerprint(HashAlg::Sha256).to_string();
    let issued = Arc::new(AtomicUsize::new(0));
    let calls = issued.clone();
    let response = json!({
        "grant": format!("{}-secret", "g".repeat(36)),
        "url": "wss://127.0.0.1:1/ssh",
        "expires_at": "2099-01-01T00:00:00Z",
        "ssh_host_key": host.public_key().to_openssh().unwrap()
    });
    let app = app()
        .route(
            "/api/v1/sandboxes/sand12345678",
            get(|| async { Json(projectless("ready")) }),
        )
        .route(MEMBER, get(|| async { Json(row("ready")) }))
        .route(
            "/api/v1/sandboxes/sand12345678/connections",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                assert_eq!(headers["authorization"], "Bearer second-secret");
                assert_eq!(body, json!({"authentication":"linked_keys"}));
                let mut response = response.clone();
                match calls.fetch_add(1, Ordering::SeqCst) {
                    1 => {
                        response["expires_at"] = json!(
                            (OffsetDateTime::now_utc() + time::Duration::seconds(4))
                                .format(&Rfc3339)
                                .unwrap()
                        )
                    }
                    2 => {
                        let changed =
                            PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
                        response["ssh_host_key"] =
                            json!(changed.public_key().to_openssh().unwrap());
                    }
                    _ => {}
                }
                async move { (StatusCode::CREATED, Json(response)) }
            }),
        );
    let h = Harness::new(app).await;
    h.login().await;
    let args = ["sandbox", "tunnel", "sand12345678"];
    for refresh in [false, true] {
        let mut cmd = h.cli(&args);
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        if refresh {
            cmd.args([
                "--transport",
                "relay",
                "--port",
                &port.to_string(),
                "--project-id",
                PROJECT,
            ]);
        }
        drop(reserved);
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut output = String::new();
        timeout(Duration::from_secs(10), async {
            loop {
                let line = lines.next_line().await.unwrap().unwrap();
                assert!(!line.contains("-secret"));
                if line.starts_with("Waiting for one connection") {
                    break;
                }
                output.push_str(&line);
                output.push('\n');
            }
        })
        .await
        .unwrap();
        assert!(output.contains("dev (sand12345678)"));
        assert!(output.contains("relay (WSS)"));
        assert!(output.contains(&fingerprint));
        let addr = output
            .lines()
            .find_map(|line| line.strip_prefix("Listening: "))
            .unwrap()
            .parse::<std::net::SocketAddr>()
            .unwrap();
        assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);
        if refresh {
            assert_eq!(addr.port(), port);
        }
        assert!(output.contains(&format!("ssh -p {} root@127.0.0.1", addr.port())));
        assert_eq!(issued.load(Ordering::SeqCst), if refresh { 2 } else { 1 });
        let _peer = TcpStream::connect(addr).await.unwrap();
        let error = super::check(
            timeout(Duration::from_secs(10), child.wait_with_output())
                .await
                .unwrap()
                .unwrap(),
            false,
        );
        assert!(
            error.contains(if refresh {
                "host key changed"
            } else {
                "WSS handshake failed"
            }),
            "{error}"
        );
        assert!(TcpStream::connect(addr).await.is_err());
    }
    assert_eq!(issued.load(Ordering::SeqCst), 3);
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = occupied.local_addr().unwrap().port().to_string();
    let error = run(h.cli(&args).args(["--port", &port]), false).await;
    assert!(error.contains("Cannot bind SSH tunnel"));
}

#[tokio::test]
async fn names_are_not_selectors_for_sandboxes_or_kittens() {
    let h = Harness::new(app()).await;
    for args in [
        &["create", "dev", "--kitten", "builder"][..],
        &["describe", "dev"],
        &["destroy", "dev"],
        &["ssh", "dev"],
        &["exec", "dev", "--", "true"],
        &["tunnel", "dev"],
    ] {
        let output = run(h.cli(&["sandbox"]).args(args), false).await;
        assert!(output.contains("expected a public ID"), "{output}");
    }
}

#[tokio::test]
async fn tunnel_validates_options_and_reports_missing_linked_keys() {
    let app = app()
        .route(
            "/api/v1/sandboxes/sand12345678",
            get(|| async { Json(projectless("ready")) }),
        )
        .route(
            "/api/v1/sandboxes/sand12345678/connections",
            post(|| async {
                (
                    StatusCode::CONFLICT,
                    Json(json!({"code":"no_linked_ssh_keys"})),
                )
            }),
        );
    let h = Harness::new(app).await;
    h.login().await;
    let output = run(&mut h.cli(&["sandbox", "tunnel", "sand12345678"]), false).await;
    assert!(output.contains("No eligible SSH keys"), "{output}");
    for args in [
        ["--port", "0"],
        ["--port", "65536"],
        ["--transport", "direct"],
    ] {
        let output = run(
            h.cli(&["sandbox", "tunnel", "sand12345678"]).args(args),
            false,
        )
        .await;
        assert!(output.contains("invalid value"), "{output}");
    }
}

#[tokio::test]
async fn waits_for_ready_and_removal_using_the_original_public_id() {
    lifecycle(COLLECTION, MEMBER, &["--project-id", PROJECT], row).await;
}

fn projectless(status: &str) -> Value {
    let mut machine = row(status);
    machine["project_id"] = Value::Null;
    machine
}

#[tokio::test]
async fn defaults_to_projectless_lifecycle_without_git_discovery() {
    lifecycle(
        "/api/v1/sandboxes",
        "/api/v1/sandboxes/sand12345678",
        &[],
        projectless,
    )
    .await;
}

#[tokio::test]
async fn rejects_snapshots_from_the_wrong_scope() {
    let app = app()
        .route(
            "/api/v1/sandboxes/sand12345678",
            get(|| async { Json(row("ready")) }),
        )
        .route(MEMBER, get(|| async { Json(projectless("ready")) }));
    let h = Harness::new(app).await;
    h.login().await;
    for scope in [&[][..], &["--project-id", PROJECT][..]] {
        let output = run(
            h.cli(&["sandbox", "describe", "sand12345678"]).args(scope),
            false,
        )
        .await;
        assert!(output.contains("Invalid sandbox response"));
    }
}

async fn lifecycle(collection: &str, member: &str, scope: &[&str], row: fn(&str) -> Value) {
    let deleted = Arc::new(AtomicBool::new(false));
    let flag = deleted.clone();
    let app = app()
        .route(
            collection,
            get(move || async move { Json(vec![row("ready")]) }).post(
                move |headers: HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(headers["authorization"], "Bearer second-secret");
                    assert_eq!(
                        body,
                        json!({"name":"dev","kitten_id":"node12345678","cpu":2,"memory_mib":2048})
                    );
                    (StatusCode::ACCEPTED, Json(row("provisioning")))
                },
            ),
        )
        .route(
            member,
            get(move || async move {
                if deleted.load(Ordering::SeqCst) {
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({"code":"sandbox_not_found"})),
                    )
                } else {
                    (StatusCode::OK, Json(row("ready")))
                }
            })
            .delete(move || async move {
                assert!(!flag.swap(true, Ordering::SeqCst));
                (StatusCode::ACCEPTED, Json(row("stopping")))
            }),
        );
    let h = Harness::new(app).await;
    h.login().await;
    for (command, expected) in [
        (
            vec!["create", "dev", "--kitten", "node12345678"],
            row("ready"),
        ),
        (vec!["list"], json!([row("ready")])),
        (vec!["describe", "sand12345678"], row("ready")),
        (vec!["destroy", "sand12345678"], row("destroyed")),
    ] {
        let result = run(
            h.cli(&["sandbox"]).args(command).args(scope).arg("--json"),
            true,
        )
        .await;
        assert_eq!(serde_json::from_str::<Value>(&result).unwrap(), expected);
    }
}

#[tokio::test]
async fn create_omits_unspecified_name_and_displays_the_generated_label() {
    let app = app().route(
        "/api/v1/sandboxes",
        post(|Json(body): Json<Value>| async move {
            assert_eq!(
                body,
                json!({"kitten_id":"node12345678", "cpu":2, "memory_mib":2048})
            );
            let mut machine = projectless("provisioning");
            machine["name"] = json!("sandbox-a1b2c3d4e5");
            (StatusCode::ACCEPTED, Json(machine))
        }),
    );
    let h = Harness::new(app).await;
    h.login().await;
    let output = run(
        &mut h.cli(&["sandbox", "create", "--kitten", "node12345678", "--no-wait"]),
        true,
    )
    .await;
    assert!(output.contains("sandbox-a1b2c3d4e5 (sand12345678)"));
}

#[tokio::test]
async fn discovers_gitlab_and_supports_custom_resources_and_no_wait_without_a_checkout() {
    let app = app()
        .route(
            "/api/v1/projects/resolve",
            get(|Query(query): Query<HashMap<String, String>>| async move {
                assert_eq!(
                    query,
                    HashMap::from([
                        ("vcs_provider".into(), "gitlab".into()),
                        ("project_vcs_path".into(), "team/sub/app".into())
                    ])
                );
                Json(json!({"id":PROJECT}))
            }),
        )
        .route(
            COLLECTION,
            post(|Json(body): Json<Value>| async move {
                assert_eq!(
                    body,
                    json!({"name":"dev", "kitten_id":"node12345678", "cpu":1, "memory_mib":1024})
                );
                let mut machine = row("provisioning");
                machine["cpu"] = json!(1);
                machine["memory_mib"] = json!(1024);
                (StatusCode::ACCEPTED, Json(machine))
            }),
        );
    let h = Harness::new(app).await;
    h.login().await;
    let output = run(
        &mut h.cli(&[
            "sandbox",
            "create",
            "dev",
            "--repository",
            "https://dev:pass-secret@gitlab.com/team/sub/app.git",
            "--kitten",
            "node12345678",
            "--cpu",
            "1",
            "--memory",
            "1024",
            "--no-wait",
        ]),
        true,
    )
    .await;
    assert!(output.contains("provisioning") && output.contains("1024 MiB"));
}

#[tokio::test]
async fn handles_rejection_without_printing_server_bodies_or_confusing_empty_with_unauthorized() {
    let app = app().route(
        COLLECTION,
        get(|headers: HeaderMap| async move {
            if headers["authorization"] == "Bearer key-secret" {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"code":"oauth_required"})),
                )
            } else {
                (StatusCode::OK, Json(json!([])))
            }
        })
        .post(|| async {
            (
                StatusCode::CONFLICT,
                Json(json!({"code":"insufficient_capacity","error":"internal-secret"})),
            )
        }),
    );
    let h = Harness::new(app).await;
    h.login().await;
    let args = ["sandbox", "list", "--project-id", PROJECT];
    assert!(
        run(h.cli(&args).env("KITTENGRID_API_KEY", "key-secret"), false)
            .await
            .contains("OAuth")
    );
    assert_eq!(run(&mut h.cli(&args), true).await, "No sandboxes found.\n");
    let error = run(
        &mut h.cli(&[
            "sandbox",
            "create",
            "dev",
            "--kitten",
            "node12345678",
            "--project-id",
            PROJECT,
        ]),
        false,
    )
    .await;
    assert!(error.contains("Insufficient capacity"));
}

#[tokio::test]
async fn lost_project_visibility_does_not_confirm_deletion() {
    let app = app().route(
        MEMBER,
        get(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"code":"project_not_found"})),
            )
        })
        .delete(|| async { (StatusCode::ACCEPTED, Json(row("stopping"))) }),
    );
    let h = Harness::new(app).await;
    h.login().await;
    let args = [
        "sandbox",
        "destroy",
        "sand12345678",
        "--project-id",
        PROJECT,
    ];
    assert!(
        run(h.cli(&args).arg("--no-wait"), true)
            .await
            .contains("stopping")
    );
    assert!(run(&mut h.cli(&args), false).await.contains("inaccessible"));
}

#[tokio::test]
async fn refuses_untrusted_paths_and_inconsistent_rows_and_reports_boot_failure() {
    let app = app()
        .route(
            COLLECTION,
            get(|| async {
                let mut bad = row("ready");
                bad["id"] = json!("../bad-secret");
                Json(vec![bad])
            })
            .post(|| async { (StatusCode::ACCEPTED, Json(row("provisioning"))) }),
        )
        .route(MEMBER, get(|| async { Json(row("failed")) }));
    let h = Harness::new(app).await;
    h.login().await;
    let error = run(
        &mut h.cli(&["sandbox", "list", "--project-id", "../escape"]),
        false,
    )
    .await;
    assert!(error.contains("Invalid project"));
    let error = run(
        &mut h.cli(&["sandbox", "list", "--project-id", PROJECT]),
        false,
    )
    .await;
    assert!(error.contains("Invalid sandbox"));
    let error = run(
        &mut h.cli(&[
            "sandbox",
            "create",
            "dev",
            "--kitten",
            "node12345678",
            "--project-id",
            PROJECT,
        ]),
        false,
    )
    .await;
    assert!(error.contains("Sandbox failed"));
    assert!(error.contains("sandbox destroy sand12345678"));
}
