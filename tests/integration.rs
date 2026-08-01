use std::process::Command;

/// Integration test: policy replay with Nginx combined log.
#[test]
fn test_policy_nginx_combined() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--drop-client-ip",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    // Should succeed (exit code 0 or 1).
    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}\nstdout: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );

    // Output should be valid JSON.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("output should be valid JSON");

    // Should have schema_version.
    assert!(json.get("schema_version").is_some());
    assert!(json.get("findings").is_some());
}

/// Integration test: policy replay with Nginx JSON log.
#[test]
fn test_policy_nginx_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--log-format",
            "nginx-json",
            "--drop-client-ip",
            "tests/fixtures/sample_nginx_json.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The privacy default can be expressed explicitly by wrappers such as the action.
#[test]
fn test_drop_client_ip_accepts_an_explicit_boolean() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--drop-client-ip=false",
            "tests/fixtures/sample_nginx_json.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Integration test: policy replay with Cloudflare log.
#[test]
fn test_policy_cloudflare() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--log-format",
            "cloudflare",
            "--drop-client-ip",
            "tests/fixtures/sample_cloudflare.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Integration test: policy replay with terminal output.
#[test]
fn test_policy_terminal() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "terminal",
            "--drop-client-ip",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Integration test: policy replay with markdown output.
#[test]
fn test_policy_markdown() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "markdown",
            "--drop-client-ip",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("# crawlreplay report"));
}

/// Integration test: policy replay with SARIF output.
#[test]
fn test_policy_sarif() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "sarif",
            "--drop-client-ip",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("SARIF output should be valid JSON");
    assert_eq!(json["version"], "2.1.0");
}

/// Integration test: verified-only filter.
#[test]
fn test_policy_verified_only() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--drop-client-ip",
            "--verified-only",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    let exit_code = output.status.code().unwrap_or(-1);
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit code: {exit_code}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // With verified-only and no IP verification data, findings should be empty.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("output should be valid JSON");
    assert_eq!(json["summary"]["total_findings"], 0);
}

/// Integration test: invalid arguments.
#[test]
fn test_invalid_args() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args(["policy"])
        .output()
        .expect("failed to execute crawlreplay");

    // Should fail with exit code 2 (invalid args).
    assert_eq!(output.status.code(), Some(2));
}

/// A release check must not derive an outbound destination from a log host.
#[test]
fn test_release_requires_explicit_baseline_origin() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "release",
            "--origin",
            "https://preview.example.net",
            "tests/fixtures/sample_nginx_json.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--baseline-origin"));
}

/// Integration test: determinism — same inputs produce same output.
#[test]
fn test_determinism() {
    let run = || -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
            .args([
                "policy",
                "--old",
                "tests/fixtures/robots_old.txt",
                "--new",
                "tests/fixtures/robots_new.txt",
                "--format",
                "json",
                "--drop-client-ip",
                "tests/fixtures/sample_nginx_combined.log",
            ])
            .output()
            .expect("failed to execute crawlreplay");
        String::from_utf8_lossy(&output.stdout).to_string()
    };

    let first = run();
    let second = run();
    assert_eq!(first, second, "output should be deterministic");
}

/// Integration test: threshold config from file.
#[test]
fn test_thresholds_from_file() {
    // Write a threshold config that should fail.
    let dir = std::env::temp_dir().join("crawlreplay_test_thresholds");
    std::fs::create_dir_all(&dir).unwrap();
    let threshold_path = dir.join("thresholds.json");
    std::fs::write(
        &threshold_path,
        r#"{"fail":{"newly_blocked":{"unique_urls":1}},"severity_overrides":[]}"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--drop-client-ip",
            "--thresholds",
            threshold_path.to_str().unwrap(),
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    // Clean up.
    let _ = std::fs::remove_dir_all(&dir);

    let exit_code = output.status.code().unwrap_or(-1);
    // Should either pass (0) or threshold-fail (1), not crash.
    assert!(
        exit_code == 0 || exit_code == 1,
        "unexpected exit: {exit_code}"
    );

    // If there are newly_blocked findings, exit should be 1.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("output should be valid JSON");
    let newly_blocked = json["summary"]["by_rule"]["newly_blocked"]
        .as_u64()
        .unwrap_or(0);
    if newly_blocked >= 1 {
        assert_eq!(exit_code, 1, "should fail when threshold exceeded");
    }
}

/// Integration test: invalid threshold file.
#[test]
fn test_invalid_thresholds_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--drop-client-ip",
            "--thresholds",
            "/nonexistent/path.json",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    // A missing configuration file is an invalid-arguments error.
    assert_eq!(output.status.code(), Some(2));
}
