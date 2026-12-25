use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn migrate(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agent-gateway-migrate"))
        .args(args)
        .env_remove("GATEWAY_MIGRATE_SOURCE_PG_URL")
        .env_remove("GATEWAY_MIGRATE_TARGET_PG_URL")
        .output()
        .unwrap()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(path)
}

#[test]
fn an_import_is_a_dry_run_unless_told_otherwise() {
    let export = fixture("legacy-export");
    for args in [
        vec!["import", "--source-dir", export.to_str().unwrap()],
        vec![
            "import",
            "--source-dir",
            export.to_str().unwrap(),
            "--dry-run",
        ],
    ] {
        let output = migrate(&args);
        assert_eq!(output.status.code(), Some(0));
        let report = json(&output);
        assert_eq!(report["mode"], "dry_run");
        assert_eq!(report["committed"], false);
        for (key, count) in [
            ("accounts_imported", 4),
            ("pools_imported", 1),
            ("apps_imported", 4),
            ("usage_rows_imported", 9),
            ("skipped_duplicates", 0),
            ("total_cost_micros", 1_812_301),
            ("total_tokens", 5_130),
        ] {
            assert_eq!(report[key], count, "{key}");
        }
        assert!(String::from_utf8_lossy(&output.stderr).contains("nothing was written"));
    }
}

#[test]
fn a_rejected_row_fails_the_command_until_it_is_accepted() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rejected-export");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("gateway_apps.jsonl"), "").unwrap();
    std::fs::write(
        dir.join("gateway_usage.jsonl"),
        "{\"ts\":\"2026-06-01T10:00:00+00:00\"}\n",
    )
    .unwrap();
    let args = ["import", "--source-dir", dir.to_str().unwrap()];
    let output = migrate(&args);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json(&output)["rejected_rows"], 1);
    let accepted = migrate(&[&args[..], &["--skip-rejected"]].concat());
    assert_eq!(accepted.status.code(), Some(0));
}

#[test]
fn parity_reports_an_unsupported_gate_with_its_own_exit_code() {
    let output = migrate(&["parity"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(json(&output)["passed"], false);
    assert_eq!(json(&output)["outcome"], "unsupported");
    assert!(String::from_utf8_lossy(&output.stderr).contains("health_readiness"));

    let recorded = std::fs::read_to_string(fixture("parity/scenarios.json")).unwrap();
    let mut scenarios: Value = serde_json::from_str(&recorded).unwrap();
    scenarios["app_auth"][3]["legacy"] = Value::from(500);
    let changed = Path::new(env!("CARGO_TARGET_TMPDIR")).join("changed-scenarios.json");
    std::fs::write(&changed, scenarios.to_string()).unwrap();
    let output = migrate(&["parity", "--fixtures", changed.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json(&output)["outcome"], "fail");
}

#[test]
fn a_failure_never_prints_a_connection_url() {
    let url = "postgres://user:hunter2@db.example.com/legacy?sslmode=disable";
    let output = migrate(&["import", "--source-pg-url", url]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("plaintext Postgres"), "{stderr}");
    assert!(
        !stderr.contains("hunter2") && !stderr.contains("db.example.com"),
        "{stderr}"
    );
}

#[test]
fn a_wrong_url_or_argument_never_prints_a_credential() {
    let local = "http://127.0.0.1:1";
    let secret_url = "http://user:hunter2@127.0.0.1:1/?token=hunter2";
    for (args, code, reason) in [
        (
            vec![
                "parity",
                "--legacy-url",
                secret_url,
                "--candidate-url",
                local,
            ],
            1,
            "--legacy-url must not have a user name",
        ),
        (
            vec![
                "parity",
                "--legacy-url",
                local,
                "--candidate-url",
                "http://hunter2:x",
            ],
            1,
            "--candidate-url is not a valid URL",
        ),
        (
            vec![
                "parity",
                "--legacy-url",
                local,
                "--candidate-url",
                "https://api.openai.com",
            ],
            1,
            "model provider",
        ),
        (
            vec![
                "parity",
                "postgres://user:hunter2@db.example.com/x\u{1b}[2J",
            ],
            2,
            "unexpected argument",
        ),
    ] {
        let output = migrate(&args);
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(
            !stderr.contains("hunter2") && !stderr.contains('\u{1b}'),
            "{stderr}"
        );
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn wrong_arguments_have_their_own_exit_code() {
    assert_eq!(migrate(&["import"]).status.code(), Some(2));
    assert_eq!(
        migrate(&["import", "--source-dir", "x", "--apply"])
            .status
            .code(),
        Some(2)
    );
}
