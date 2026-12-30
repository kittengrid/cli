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
    Router::new().route("/oauth/token", post(token)).route(
        "/api/v1/kittens",
        get(|| async {
            Json(json!([{
                "kitten_id":"node12345678", "scope":"organization", "online":true, "name":"builder"
            }]))
        }),
    )
}

#[tokio::test]
async fn waits_for_ready_and_removal_using_the_original_public_id() {
    let deleted = Arc::new(AtomicBool::new(false));
    let flag = deleted.clone();
    let app = app()
        .route(
            COLLECTION,
            get(|| async { Json(vec![row("ready")]) }).post(
                |headers: HeaderMap, Json(body): Json<Value>| async move {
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
            MEMBER,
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
        (vec!["create", "dev", "--kitten", "builder"], row("ready")),
        (vec!["list"], json!([row("ready")])),
        (vec!["describe", "dev"], row("ready")),
        (vec!["destroy", "dev"], row("destroyed")),
    ] {
        let result = run(
            h.cli(&["sandbox"])
                .args(command)
                .args(["--project-id", PROJECT, "--json"]),
            true,
        )
        .await;
        assert_eq!(serde_json::from_str::<Value>(&result).unwrap(), expected);
    }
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
            "builder",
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
    let app = app()
        .route(COLLECTION, get(|| async { Json(vec![row("ready")]) }))
        .route(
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
    let args = ["sandbox", "destroy", "dev", "--project-id", PROJECT];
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
        &mut h.cli(&["sandbox", "destroy", "dev", "--project-id", PROJECT]),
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
            "builder",
            "--project-id",
            PROJECT,
        ]),
        false,
    )
    .await;
    assert!(error.contains("Sandbox failed"));
}
