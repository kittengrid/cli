use std::process::Command;

#[test]
fn version_is_baked_into_the_executable() {
    let version = option_env!("KITTENGRID_CLI_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_kittengrid"))
            .env("KITTENGRID_CLI_VERSION", "runtime-override")
            .arg(flag)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, format!("kittengrid {version}\n").as_bytes());
        assert!(output.stderr.is_empty());
    }
}
