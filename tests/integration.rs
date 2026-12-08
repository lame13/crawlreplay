use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};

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
            "--cohort",
            "site=/*",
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
    assert!(String::from_utf8_lossy(&output.stdout).contains("[site]"));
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
            "--cohort",
            "site=/*",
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
    let run = &json["runs"][0];
    assert!(run["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |result| result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .contains("%3CREDACTED%3E")
        ));
    for result in run["results"].as_array().unwrap() {
        let rule = &run["tool"]["driver"]["rules"][result["ruleIndex"].as_u64().unwrap() as usize];
        assert_eq!(result["ruleId"], rule["id"]);
        assert!(rule["shortDescription"]["text"].is_string());
        assert!(result["properties"]["crawler"].is_string());
        assert_eq!(result["properties"]["cohorts"], serde_json::json!(["site"]));
    }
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

#[test]
fn test_policy_html_is_self_contained() {
    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "html",
            "--drop-client-ip",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");

    assert_eq!(output.status.code(), Some(0));
    let html = String::from_utf8_lossy(&output.stdout);
    assert!(html.contains("<!doctype html>"));
    assert!(html.contains("Crawler release impact"));
    assert!(!html.contains("<link "));
    assert!(!html.contains("<img "));
}

#[test]
fn test_policy_crawler_time_and_cohort_filters() {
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
            "--crawler",
            "Google",
            "--cohort",
            "catalog=/catalog/*",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = json["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|finding| finding["crawler"]
        .as_str()
        .unwrap_or_default()
        .contains("Google")));
    assert!(findings.iter().all(|finding| finding["cohorts"]
        .as_array()
        .is_some_and(|cohorts| cohorts.iter().any(|cohort| cohort == "catalog"))));

    let future = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "policy",
            "--old",
            "tests/fixtures/robots_old.txt",
            "--new",
            "tests/fixtures/robots_new.txt",
            "--format",
            "json",
            "--drop-client-ip",
            "--since",
            "2030-01-01T00:00:00Z",
            "tests/fixtures/sample_nginx_combined.log",
        ])
        .output()
        .expect("failed to execute crawlreplay");
    assert_eq!(future.status.code(), Some(0));
    let future_json: serde_json::Value = serde_json::from_slice(&future.stdout).unwrap();
    assert_eq!(future_json["summary"]["total_findings"], 0);
}

#[test]
fn test_check_manifest_writes_multiple_reports() {
    let directory = tempfile::tempdir().unwrap();
    for name in ["sample_nginx_json.log", "robots_old.txt", "robots_new.txt"] {
        std::fs::copy(
            format!("tests/fixtures/{name}"),
            directory.path().join(name),
        )
        .unwrap();
    }
    let manifest = directory.path().join("crawlreplay.toml");
    std::fs::write(
        &manifest,
        r#"version = 1

[input]
logs = ["sample_nginx_json.log"]
log_format = "nginx-json"

[policy]
old = "robots_old.txt"
new = "robots_new.txt"

[reports]
formats = ["json", "html"]
directory = "reports"

[thresholds.fail.newly_blocked]
unique_urls = 100
"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args(["check", manifest.to_str().unwrap()])
        .output()
        .expect("failed to execute crawlreplay");
    assert_eq!(output.status.code(), Some(0));

    let reports = directory.path().join("reports");
    let json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(reports.join("crawlreplay-report-json.json")).unwrap(),
    )
    .unwrap();
    assert!(json["findings"].is_array());
    let html = std::fs::read_to_string(reports.join("crawlreplay-report-html.html")).unwrap();
    assert!(html.contains("Impact matrix"));
}

#[test]
fn test_release_uses_baseline_snapshot() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 4096];
        let count = stream.read(&mut request).unwrap();
        assert!(request[..count].starts_with(b"GET /page "));
        stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><p>Candidate unavailable</p></body></html>",
            )
            .unwrap();
    });

    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("access.log");
    std::fs::write(
        &log,
        r#"{"time_local":"2026-12-08T12:00:00Z","remote_addr":"66.249.64.1","request_method":"HEAD","request_uri":"/page","http_user_agent":"Googlebot/2.1","server_name":"baseline.example"}
{"request_method":"HEAD","request_uri":"/page","http_user_agent":"bingbot/2.0"}"#,
    )
    .unwrap();
    let snapshot = directory.path().join("baseline.json");
    let snapshot_json = serde_json::json!({
        "schema_version": "1.0.0",
        "tool_version": "0.2.0",
        "origin": "https://baseline.example",
        "entries": [{
            "public_url": "https://baseline.example/page",
            "request_count": 1,
            "crawlers": [{
                "identity": {
                    "family": "Google",
                    "product": "Web search",
                    "verdict": "Verified",
                    "verification_method": "fixture",
                    "evidence_timestamp": null,
                    "registry_version": null
                },
                "request_count": 1
            }],
            "observation": {
                "requested_url": "https://baseline.example/page",
                "fetch_url": null,
                "method": "GET",
                "status": 200,
                "redirects": [],
                "canonical": null,
                "robots_meta": [],
                "x_robots_tags": [],
                "hreflang": [],
                "schema_types": [],
                "indexable": true,
                "content_fingerprint": null,
                "timing_ms": 1,
                "error": null
            },
            "error": null
        }]
    });
    std::fs::write(
        &snapshot,
        serde_json::to_vec_pretty(&snapshot_json).unwrap(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "release",
            "--baseline-snapshot",
            snapshot.to_str().unwrap(),
            "--origin",
            &format!("http://{address}"),
            "--allow-private",
            "--cohort",
            "core=/page",
            "--format",
            "json",
            log.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute crawlreplay");
    server.join().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let status: Vec<_> = findings
        .iter()
        .filter(|f| f["rule_id"] == "status_regression")
        .collect();
    assert_eq!(status.len(), 2);
    for finding in status {
        let line = if finding["crawler"].as_str().unwrap().starts_with("Google") {
            1
        } else {
            2
        };
        assert_eq!(
            finding["source_refs"],
            serde_json::json!([format!("{}:{line}", log.display())])
        );
    }
    assert!(findings.iter().any(|finding| {
        finding["rule_id"] == "status_regression"
            && finding["crawler"] == "Google — Web search (verified)"
            && finding["cohorts"]
                .as_array()
                .is_some_and(|cohorts| cohorts.iter().any(|cohort| cohort == "core"))
    }));
}

#[test]
fn test_snapshot_create_is_gzip_and_redacts_query_values() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 4096];
        let _ = stream.read(&mut request).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><p>Production page</p></body></html>",
            )
            .unwrap();
    });

    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("access.log");
    std::fs::write(
        &log,
        r#"{"time_local":"2026-12-08T12:00:00Z","remote_addr":"66.249.64.1","request_method":"GET","request_uri":"/page?token=secret","http_user_agent":"Googlebot/2.1","server_name":"example.com"}"#,
    )
    .unwrap();
    let snapshot = directory.path().join("baseline.json.gz");

    let output = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .args([
            "snapshot",
            "create",
            "--origin",
            &format!("http://{address}"),
            "--allow-private",
            "--output",
            snapshot.to_str().unwrap(),
            log.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute crawlreplay");
    server.join().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let compressed = std::fs::read(&snapshot).unwrap();
    assert_eq!(&compressed[..2], &[0x1f, 0x8b]);
    let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut json = String::new();
    decoder.read_to_string(&mut json).unwrap();
    assert!(!json.contains("secret"));
    assert!(json.contains("<REDACTED>"));
    let pack: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(pack["schema_version"], "1.0.0");
    assert_eq!(pack["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn combined_manifest_reads_stdin_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("old.txt"), "User-agent: *\nAllow: /\n").unwrap();
    std::fs::write(dir.path().join("new.txt"), "User-agent: *\nDisallow: /\n").unwrap();
    std::fs::write(dir.path().join("snapshot.json"), r#"{"schema_version":"1.0.0","tool_version":"0.2.0","origin":"https://example.com","entries":[]}"#).unwrap();
    let manifest = dir.path().join("crawlreplay.toml");
    std::fs::write(
        &manifest,
        r#"
[input]
logs = ["-"]
[targets]
candidate_origin = "https://preview.example"
baseline_snapshot = "snapshot.json"
[policy]
old = "old.txt"
new = "new.txt"
[reports]
formats = ["json"]
"#,
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_crawlreplay"))
        .arg("check")
        .arg(manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"request_method":"GET","request_uri":"/page","http_user_agent":"Googlebot/2.1"}"#,
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["summary"]["by_rule"],
        serde_json::json!({"newly_blocked":1,"baseline_failure":1})
    );
}
