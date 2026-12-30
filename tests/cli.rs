mod sandboxes;

use axum::{
    Form, Json, Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use reqwest::Url;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    process::{Output, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};

struct Harness {
    home: TempDir,
    config: PathBuf,
    backend: String,
}

impl Harness {
    async fn new(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let home = tempfile::tempdir().unwrap();
        let base = if cfg!(target_os = "macos") {
            home.path().join("Library/Application Support")
        } else {
            home.path().to_owned()
        };
        let config = base.join("kittengrid-cli");
        Self {
            home,
            config,
            backend,
        }
    }

    fn cli(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kittengrid"));
        cmd.env_clear()
            .current_dir(self.home.path())
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path())
            .env("KITTENGRID_API_URL", &self.backend)
            .args(args)
            .kill_on_drop(true);
        cmd
    }

    fn auth_file(&self) -> PathBuf {
        self.config.join("authn.json")
    }

    fn save(&self, data: Value) {
        fs::create_dir_all(&self.config).unwrap();
        let file = tempfile::NamedTempFile::new_in(&self.config).unwrap();
        serde_json::to_writer(&file, &data).unwrap();
        file.persist(self.auth_file()).unwrap();
    }

    async fn login(&self) {
        let mut child = self
            .cli(&["login", "--manual"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        timeout(Duration::from_secs(10), async {
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            assert!(
                lines
                    .next_line()
                    .await
                    .unwrap()
                    .unwrap()
                    .contains("Kittengrid CLI")
            );
            let url = Url::parse(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(url.path(), "/oauth/authorize");
            let params: HashMap<_, _> = url.query_pairs().collect();
            assert_eq!(params["client_id"], "kittengrid-cli");
            assert_eq!(params["code_challenge_method"], "S256");
            assert_eq!(
                params["redirect_uri"],
                format!("{}/oauth/manual", self.backend)
            );
            let handoff = json!({"state": params["state"], "code": "code-secret"});
            child
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{handoff}\n").as_bytes())
                .await
                .unwrap();
            check(child.wait_with_output().await.unwrap(), true);
            while let Some(line) = lines.next_line().await.unwrap() {
                assert!(!line.contains("-secret"));
            }
        })
        .await
        .unwrap();
    }
}

fn check(output: Output, success: bool) -> String {
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains("-secret") && !stderr.contains("-secret"));
    assert_eq!(output.status.success(), success, "{stdout}\n{stderr}");
    if success { stdout } else { stderr }
}

async fn run(cmd: &mut Command, success: bool) -> String {
    check(
        timeout(Duration::from_secs(10), cmd.output())
            .await
            .unwrap()
            .unwrap(),
        success,
    )
}

type Fields = Form<HashMap<String, String>>;

async fn token(Form(fields): Fields) -> Json<Value> {
    assert_eq!(fields["client_id"], "kittengrid-cli");
    assert!(!fields.contains_key("client_secret"));
    match fields["grant_type"].as_str() {
        "authorization_code" => {
            assert_eq!(fields["code"], "code-secret");
            assert!(fields["code_verifier"].len() >= 43);
            Json(
                json!({"access_token":"first-secret", "refresh_token":"refresh-secret", "token_type":"Bearer", "expires_in":1}),
            )
        }
        "refresh_token" => {
            assert_eq!(fields["refresh_token"], "refresh-secret");
            Json(
                json!({"access_token":"second-secret", "refresh_token":"rotated-secret", "token_type":"Bearer", "expires_in":3600}),
            )
        }
        _ => panic!("unexpected OAuth grant"),
    }
}

async fn me(headers: HeaderMap) -> Response {
    match headers["authorization"].to_str().unwrap() {
        "Bearer second-secret" => Json(json!({"authentication":"oauth", "organization":{"name":"Acme"}, "user":{"nickname":"dev", "email":"dev@example.test"}})).into_response(),
        "Bearer key-secret" => Json(json!({"authentication":"api_key", "organization":{"name":"Team"}, "user":null})).into_response(),
        "Bearer forbidden-secret" => (StatusCode::FORBIDDEN, "server-secret").into_response(),
        "Bearer redirect-secret" => Redirect::temporary("/unexpected").into_response(),
        "Bearer malformed-secret" => Json(json!({"authentication":"oauth", "organization":{"name":"server-secret"}, "user":null})).into_response(),
        _ => (StatusCode::UNAUTHORIZED, "server-secret").into_response(),
    }
}

#[tokio::test]
async fn kitten_list_uses_rotating_oauth_or_an_explicit_key_and_prints_only_public_fields() {
    let app = Router::new().route("/oauth/token", post(token)).route(
        "/api/v1/kittens",
        get(|headers: HeaderMap| async move {
            let shared = json!({
                "kitten_id":"7ia79uwdfc4j", "name":"builder", "scope":"organization",
                "online":true, "registration_id":"internal-secret"
            });
            let personal = json!({
                "kitten_id":"ab12cd34ef56", "name":"laptop", "scope":"personal", "online":false
            });
            match headers["authorization"].to_str().unwrap() {
                "Bearer second-secret" => Json(vec![shared, personal]),
                "Bearer key-secret" => Json(vec![shared]),
                _ => panic!("unexpected bearer"),
            }
        }),
    );
    let h = Harness::new(app).await;
    h.login().await;
    let table = run(&mut h.cli(&["kitten", "list"]), true).await;
    assert_eq!(
        table,
        concat!(
            "ID            NAME     SCOPE         STATUS\n",
            "7ia79uwdfc4j  builder  organization  online\n",
            "ab12cd34ef56  laptop   personal      offline\n"
        )
    );
    let result = run(
        h.cli(&["kitten", "list", "--json"])
            .env("KITTENGRID_API_KEY", "key-secret"),
        true,
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&result).unwrap(),
        json!([{
            "kitten_id":"7ia79uwdfc4j", "name":"builder", "scope":"organization", "online":true
        }])
    );
}

#[tokio::test]
async fn kitten_list_distinguishes_empty_results_from_missing_credentials() {
    let h = Harness::new(Router::new().route("/api/v1/kittens", get(|| async { Json(json!([])) })))
        .await;
    let args = ["kitten", "list"];
    assert!(
        run(&mut h.cli(&args), false)
            .await
            .contains("kittengrid login")
    );
    h.save(json!({"api_key":"key-secret"}));
    assert_eq!(run(&mut h.cli(&args), true).await, "No kittens found.\n");
    assert_eq!(run(h.cli(&args).arg("--json"), true).await, "[]\n");
}

#[tokio::test]
async fn kitten_list_rejects_bad_rows_and_errors_without_echoing_server_data() {
    let h = Harness::new(Router::new().route("/api/v1/kittens", get(|headers: HeaderMap| async move {
        match headers["authorization"].to_str().unwrap() {
            "Bearer redirect-secret" => Redirect::temporary("/unexpected").into_response(),
            "Bearer malformed-secret" => Json(json!([{
                "kitten_id":"7ia79uwdfc4j", "name":"bad\u{1b}[2J-secret", "scope":"personal", "online":true
            }])).into_response(),
            _ => (StatusCode::UNAUTHORIZED, "server-secret").into_response(),
        }
    }))).await;
    for (key, message) in [
        ("invalid-secret", "401"),
        ("redirect-secret", "307"),
        ("malformed-secret", "Invalid kitten list"),
    ] {
        let error = run(
            h.cli(&["kitten", "list"]).env("KITTENGRID_API_KEY", key),
            false,
        )
        .await;
        assert!(error.contains(message));
    }
}

#[tokio::test]
async fn login_whoami_refresh_and_logout_use_one_independent_cli_session() {
    let app = Router::new()
        .route("/oauth/token", post(token))
        .route("/api/v1/me", get(me))
        .route(
            "/oauth/revoke",
            post(|Form(fields): Fields| async move {
                assert_eq!(fields["client_id"], "kittengrid-cli");
                assert_eq!(fields["token_type_hint"], "refresh_token");
                assert_eq!(fields["token"], "rotated-secret");
                StatusCode::OK
            }),
        );
    let h = Harness::new(app).await;
    h.login().await;
    let saved = || serde_json::from_slice::<Value>(&fs::read(h.auth_file()).unwrap()).unwrap();
    assert_eq!(saved()["oauth"]["client_id"], "kittengrid-cli");
    assert_eq!(saved()["oauth"]["api_url"], format!("{}/", h.backend));
    assert_eq!(saved()["oauth"]["refresh_token"], "refresh-secret");
    for sibling in ["kittengrid-agent", "kittengrid-kitten"] {
        assert!(!h.config.parent().unwrap().join(sibling).exists());
    }
    let result = run(
        h.cli(&["whoami", "--json"])
            .env("KITTENGRID_API_KEY", "key-secret"),
        true,
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&result).unwrap(),
        json!({"authentication":"api_key", "organization":{"name":"Team"}, "user":null})
    );
    assert_eq!(saved()["oauth"]["refresh_token"], "refresh-secret");
    let result = run(&mut h.cli(&["whoami"]), true).await;
    assert!(
        result.contains("OAuth") && result.contains("dev@example.test") && result.contains("Acme")
    );
    assert_eq!(saved()["oauth"]["refresh_token"], "rotated-secret");
    assert!(
        run(&mut h.cli(&["logout"]), true)
            .await
            .contains("Logged out")
    );
    assert!(!h.auth_file().exists());
    assert!(
        run(&mut h.cli(&["logout"]), true)
            .await
            .contains("No saved")
    );
    assert!(
        run(&mut h.cli(&["whoami"]), false)
            .await
            .contains("kittengrid login")
    );
}

#[tokio::test]
async fn failed_revocation_retains_the_exact_session_and_does_not_refresh() {
    let app = Router::new().route("/oauth/token", post(token)).route(
        "/oauth/revoke",
        post(|Form(fields): Fields| async move {
            assert_eq!(fields["token"], "refresh-secret");
            (StatusCode::SERVICE_UNAVAILABLE, "server-secret")
        }),
    );
    let h = Harness::new(app).await;
    h.login().await;
    let before = fs::read(h.auth_file()).unwrap();
    assert!(run(&mut h.cli(&["logout"]), false).await.contains("503"));
    assert_eq!(fs::read(h.auth_file()).unwrap(), before);
}

#[tokio::test]
async fn api_keys_work_without_oauth_and_are_never_removed_by_logout() {
    let h = Harness::new(Router::new().route("/api/v1/me", get(me))).await;
    h.save(json!({"api_key":"key-secret"}));
    let before = fs::read(h.auth_file()).unwrap();
    assert!(
        run(&mut h.cli(&["logout"]), true)
            .await
            .contains("No saved")
    );
    assert_eq!(fs::read(h.auth_file()).unwrap(), before);
    assert!(run(&mut h.cli(&["whoami"]), true).await.contains("API key"));
    assert!(
        run(&mut h.cli(&["whoami", "--no-auth-file"]), false)
            .await
            .contains("Not authenticated")
    );
    assert!(
        run(&mut h.cli(&["login", "--no-auth-file"]), false)
            .await
            .contains("requires an authentication file")
    );
}

#[tokio::test]
async fn errors_do_not_echo_credentials_or_follow_redirects() {
    let h = Harness::new(Router::new().route("/api/v1/me", get(me))).await;
    for (key, message) in [
        ("invalid-secret", "401"),
        ("forbidden-secret", "403"),
        ("redirect-secret", "307"),
        ("malformed-secret", "Invalid identity"),
    ] {
        assert!(
            run(h.cli(&["whoami"]).env("KITTENGRID_API_KEY", key), false)
                .await
                .contains(message)
        );
    }
    for cmd in ["login", "logout", "whoami"] {
        run(
            h.cli(&[cmd, "--help"])
                .env("KITTENGRID_API_KEY", "key-secret")
                .env("KITTENGRID_API_URL", "https://bad-secret@invalid"),
            true,
        )
        .await;
    }
    assert!(
        run(
            &mut h.cli(&["whoami", "--api-url", "https://bad-secret@invalid"]),
            false
        )
        .await
        .contains("Invalid api_url")
    );
}

#[tokio::test]
async fn config_is_explicit_outside_the_user_directory_and_flags_override_env_and_yaml() {
    let h = Harness::new(Router::new().route("/api/v1/me", get(me))).await;
    fs::create_dir_all(&h.config).unwrap();
    fs::write(
        h.config.join("config.yaml"),
        format!("api_url: {}\napi_key: key-secret\n", h.backend),
    )
    .unwrap();
    fs::write(
        h.home.path().join("kittengrid.yml"),
        "api_url: http://untrusted.invalid\n",
    )
    .unwrap();
    let result = run(h.cli(&["whoami"]).env_remove("KITTENGRID_API_URL"), true).await;
    assert!(result.contains("Organization: Team"));
    fs::write(
        h.home.path().join("explicit.yml"),
        "api_key: invalid-secret\n",
    )
    .unwrap();
    let args = ["--config", "explicit.yml", "whoami"];
    assert!(run(&mut h.cli(&args), false).await.contains("401"));
    run(h.cli(&args).env("KITTENGRID_API_KEY", "key-secret"), true).await;
    run(
        h.cli(&args)
            .env("KITTENGRID_API_KEY", "invalid-secret")
            .args(["--api-key", "key-secret"]),
        true,
    )
    .await;
    fs::write(
        h.config.join("config.yaml"),
        "unexpected-secret: [key-secret]\n",
    )
    .unwrap();
    assert!(
        run(&mut h.cli(&["whoami"]), false)
            .await
            .contains("Invalid configuration")
    );
    run(
        h.cli(&["whoami", "--no-global-config"])
            .env("KITTENGRID_API_KEY", "key-secret"),
        true,
    )
    .await;
}
