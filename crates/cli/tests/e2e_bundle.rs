use std::fs::{self, File};
use std::path::PathBuf;
use std::process::Command;

use pybolt_core::{cache_root_dir, read_footer};

fn python_available() -> bool {
    Command::new("python")
        .arg("--version")
        .output()
        .or_else(|_| Command::new("python3").arg("--version").output())
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn e2e_build_inspect_and_run_hello() {
    if !python_available() {
        eprintln!("Skipping e2e_build_inspect_and_run_hello: python not found on PATH");
        return;
    }

    let pybolt_exe = PathBuf::from(env!("CARGO_BIN_EXE_pybolt"));
    let stub_name = if cfg!(windows) {
        "pybolt-stub.exe"
    } else {
        "pybolt-stub"
    };
    let stub_path = pybolt_exe
        .parent()
        .expect("pybolt binary has parent")
        .join(stub_name);

    if !stub_path.is_file() {
        panic!(
            "Stub binary not found at {}. Run `cargo build --workspace` before running e2e tests.",
            stub_path.display()
        );
    }

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let hello_py = workspace_root.join("examples").join("hello.py");

    let tmp_dir = std::env::temp_dir().join(format!("pybolt_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let out_name = if cfg!(windows) {
        "hello_test.exe"
    } else {
        "hello_test"
    };
    let out_exe = tmp_dir.join(out_name);

    let build_out = Command::new(&pybolt_exe)
        .arg("build")
        .arg(&hello_py)
        .args([
            "--name",
            "hello_test",
            "--single-file",
            "--stdlib-zip",
            "--pyc",
            "--crash-log",
            "--no-cache",
            "--stub",
        ])
        .arg(&stub_path)
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("failed to execute pybolt build");

    assert!(
        build_out.status.success(),
        "pybolt build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    assert!(out_exe.is_file(), "output executable not created");

    let inspect_out = Command::new(&pybolt_exe)
        .arg("inspect")
        .arg(&out_exe)
        .output()
        .expect("failed to execute pybolt inspect");
    assert!(inspect_out.status.success());
    let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(
        inspect_stdout.contains("Layers ("),
        "expected Layers section in inspect output:\n{inspect_stdout}"
    );

    let run_out = Command::new(&out_exe)
        .args(["foo", "bar"])
        .output()
        .expect("failed to execute bundled exe");
    assert!(
        run_out.status.success(),
        "bundled exe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(run_stdout.trim())
        .unwrap_or_else(|e| panic!("invalid JSON output `{run_stdout}`: {e}"));
    assert_eq!(parsed["message"], "Hello from PyBolt!");
    assert_eq!(parsed["args"], serde_json::json!(["foo", "bar"]));

    // Verify P0 crash-log fix: no empty *_error.txt created on successful run.
    let err_log = tmp_dir.join("hello_test_error.txt");
    assert!(
        !err_log.exists(),
        "crash log should not be created on normal exit: {}",
        err_log.display()
    );

    // Clean up bundle cache entry created by running the test exe.
    if let Ok(mut f) = File::open(&out_exe) {
        if let Ok(Some(footer)) = read_footer(&mut f) {
            let cdir = cache_root_dir().join(&footer.manifest.bundle_id);
            let _ = fs::remove_dir_all(&cdir);
        }
    }
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn e2e_onedir_and_bytecode_only() {
    if !python_available() {
        eprintln!("Skipping e2e_onedir_and_bytecode_only: python not found on PATH");
        return;
    }

    let pybolt_exe = PathBuf::from(env!("CARGO_BIN_EXE_pybolt"));
    let stub_name = if cfg!(windows) { "pybolt-stub.exe" } else { "pybolt-stub" };
    let stub_path = pybolt_exe.parent().unwrap().join(stub_name);
    if !stub_path.is_file() {
        panic!("Stub binary not found at {}", stub_path.display());
    }

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let hello_py = workspace_root.join("examples").join("hello.py");

    let tmp_dir = std::env::temp_dir().join(format!("pybolt_e2e_onedir_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let out_name = if cfg!(windows) { "hello_dir.exe" } else { "hello_dir" };
    let out_target = tmp_dir.join(out_name);

    let build_out = Command::new(&pybolt_exe)
        .arg("build")
        .arg(&hello_py)
        .args([
            "--onedir",
            "--bytecode-only",
            "--single-file",
            "--stdlib-zip",
            "--pyc",
            "--no-cache",
            "--stub",
        ])
        .arg(&stub_path)
        .arg("-o")
        .arg(&out_target)
        .output()
        .expect("failed to run pybolt build --onedir");

    assert!(
        build_out.status.success(),
        "pybolt build --onedir failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );

    let dir_path = tmp_dir.join("hello_dir");
    let exe_in_dir = dir_path.join(out_name);
    assert!(exe_in_dir.is_file(), "onedir exe not created");
    assert!(dir_path.join("app/hello.pyc").is_file(), "hello.pyc missing");
    assert!(!dir_path.join("app/hello.py").exists(), "hello.py should be omitted");

    let run_out = Command::new(&exe_in_dir)
        .args(["baz"])
        .output()
        .expect("failed to run onedir exe");
    assert!(
        run_out.status.success(),
        "onedir exe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&run_out.stdout).trim()).unwrap();
    assert_eq!(parsed["message"], "Hello from PyBolt!");
    assert_eq!(parsed["args"], serde_json::json!(["baz"]));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn e2e_hash_cache_and_deps_zip() {
    if !python_available() {
        eprintln!("Skipping e2e_hash_cache_and_deps_zip: python not found on PATH");
        return;
    }

    let pybolt_exe = PathBuf::from(env!("CARGO_BIN_EXE_pybolt"));
    let stub_name = if cfg!(windows) { "pybolt-stub.exe" } else { "pybolt-stub" };
    let stub_path = pybolt_exe.parent().unwrap().join(stub_name);

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let hello_py = workspace_root.join("examples").join("hello.py");

    let tmp_dir = std::env::temp_dir().join(format!("pybolt_e2e_cache_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let out_name = if cfg!(windows) { "hello_cache.exe" } else { "hello_cache" };
    let out_exe = tmp_dir.join(out_name);

    for _ in 0..2 {
        let build_out = Command::new(&pybolt_exe)
            .arg("build")
            .arg(&hello_py)
            .args([
                "--name",
                "hello_cache",
                "--single-file",
                "--stdlib-zip",
                "--deps-zip",
                "--pyc",
                "--stub",
            ])
            .arg(&stub_path)
            .arg("-o")
            .arg(&out_exe)
            .output()
            .expect("failed to run cached pybolt build");
        assert!(
            build_out.status.success(),
            "cached build failed:\n{}",
            String::from_utf8_lossy(&build_out.stderr)
        );
    }

    let run_out = Command::new(&out_exe).output().unwrap();
    assert!(run_out.status.success());

    if let Ok(mut f) = File::open(&out_exe) {
        if let Ok(Some(footer)) = read_footer(&mut f) {
            let cdir = cache_root_dir().join(&footer.manifest.bundle_id);
            let _ = fs::remove_dir_all(&cdir);
        }
    }
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn e2e_autotrim_and_async_boot() {
    if !python_available() {
        eprintln!("Skipping e2e_autotrim_and_async_boot: python not found on PATH");
        return;
    }

    let pybolt_exe = PathBuf::from(env!("CARGO_BIN_EXE_pybolt"));
    let stub_name = if cfg!(windows) { "pybolt-stub.exe" } else { "pybolt-stub" };
    let stub_path = pybolt_exe.parent().unwrap().join(stub_name);

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let hello_py = workspace_root.join("examples").join("hello.py");

    let tmp_dir = std::env::temp_dir().join(format!("pybolt_e2e_trim_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let lock_path = tmp_dir.join("pybolt.trim.lock");
    let out_name = if cfg!(windows) { "hello_trim.exe" } else { "hello_trim" };
    let out_exe = tmp_dir.join(out_name);

    let build_out = Command::new(&pybolt_exe)
        .arg("build")
        .arg(&hello_py)
        .args([
            "--name",
            "hello_trim",
            "--single-file",
            "--auto-trim",
            "--auto-trim-seconds",
            "4",
            "--async-boot",
            "--trim-lock",
        ])
        .arg(&lock_path)
        .arg("--stub")
        .arg(&stub_path)
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("failed to execute auto-trim build");
    assert!(
        build_out.status.success(),
        "auto-trim build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    assert!(lock_path.is_file(), "pybolt.trim.lock should be created");

    let run_out = Command::new(&out_exe).output().unwrap();
    assert!(
        run_out.status.success(),
        "trimmed exe failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&run_out.stdout).trim()).unwrap();
    assert_eq!(parsed["message"], "Hello from PyBolt!");

    if let Ok(mut f) = File::open(&out_exe) {
        if let Ok(Some(footer)) = read_footer(&mut f) {
            let _ = fs::remove_dir_all(cache_root_dir().join(&footer.manifest.bundle_id));
        }
    }
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn e2e_thin_fleet_and_signed_hot_patch() {
    if !python_available() {
        eprintln!("Skipping e2e_thin_fleet_and_signed_hot_patch: python not found on PATH");
        return;
    }

    let pybolt_exe = PathBuf::from(env!("CARGO_BIN_EXE_pybolt"));
    let stub_name = if cfg!(windows) { "pybolt-stub.exe" } else { "pybolt-stub" };
    let stub_path = pybolt_exe.parent().unwrap().join(stub_name);

    let tmp_dir = std::env::temp_dir().join(format!("pybolt_e2e_patch_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let key_path = tmp_dir.join("release.key");
    let pub_path = tmp_dir.join("release.key.pub");
    let keygen_out = Command::new(&pybolt_exe)
        .args(["keygen", "-o"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(keygen_out.status.success());
    assert!(pub_path.is_file());

    let app_dir = tmp_dir.join("app_src");
    fs::create_dir_all(&app_dir).unwrap();
    let script = app_dir.join("main.py");
    fs::write(&script, "print('VERSION_1')\n").unwrap();

    let store_dir = tmp_dir.join("layer_store");
    let v1_exe = tmp_dir.join(if cfg!(windows) { "app_v1.exe" } else { "app_v1" });
    let v2_exe = tmp_dir.join(if cfg!(windows) { "app_v2.exe" } else { "app_v2" });

    let b1 = Command::new(&pybolt_exe)
        .arg("build")
        .arg(&script)
        .args([
            "--name",
            "patch_demo",
            "--single-file",
            "--thin",
            "--layer-store",
        ])
        .arg(&store_dir)
        .args(["--patch-pubkey"])
        .arg(&pub_path)
        .args(["--patch-epoch", "1", "--stub"])
        .arg(&stub_path)
        .arg("-o")
        .arg(&v1_exe)
        .output()
        .unwrap();
    assert!(
        b1.status.success(),
        "thin v1 build failed:\n{}",
        String::from_utf8_lossy(&b1.stderr)
    );
    // Thin EXE must be small (stub + tiny app/manifest) and store runtime in layer_store
    let stub_len = fs::metadata(&stub_path).unwrap().len();
    assert!(fs::metadata(&v1_exe).unwrap().len() < stub_len + 1024 * 1024);
    assert!(store_dir.is_dir());

    let run_v1 = Command::new(&v1_exe).output().unwrap();
    assert!(
        run_v1.status.success(),
        "thin v1 run failed: {}",
        String::from_utf8_lossy(&run_v1.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_v1.stdout).trim(), "VERSION_1");

    // Build v2 (standalone or full layers for diffing) and create signed .pybpatch
    fs::write(&script, "print('VERSION_2')\n").unwrap();
    let b2 = Command::new(&pybolt_exe)
        .arg("build")
        .arg(&script)
        .args(["--name", "patch_demo", "--single-file", "--patch-pubkey"])
        .arg(&pub_path)
        .args(["--patch-epoch", "2", "--stub"])
        .arg(&stub_path)
        .arg("-o")
        .arg(&v2_exe)
        .output()
        .unwrap();
    assert!(b2.status.success());

    let patch_file = tmp_dir.join("v1_to_v2.pybpatch");
    let diff_out = Command::new(&pybolt_exe)
        .arg("diff")
        .arg(&v1_exe)
        .arg(&v2_exe)
        .args(["-o"])
        .arg(&patch_file)
        .args(["--sign-key"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    assert!(fs::metadata(&patch_file).unwrap().len() < 512 * 1024);

    let patch_out = Command::new(&pybolt_exe)
        .arg("patch")
        .arg(&v1_exe)
        .arg(&patch_file)
        .output()
        .unwrap();
    assert!(
        patch_out.status.success(),
        "patch failed: {}",
        String::from_utf8_lossy(&patch_out.stderr)
    );

    // Running v1_exe should now execute VERSION_2 via cache-side override!
    let run_patched = Command::new(&v1_exe).output().unwrap();
    assert!(
        run_patched.status.success(),
        "patched v1 run failed: {}",
        String::from_utf8_lossy(&run_patched.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_patched.stdout).trim(), "VERSION_2");

    // Cleanup caches
    for exe in [&v1_exe, &v2_exe] {
        if let Ok(mut f) = File::open(exe) {
            if let Ok(Some(footer)) = read_footer(&mut f) {
                let _ = fs::remove_dir_all(cache_root_dir().join(&footer.manifest.bundle_id));
                let _ = fs::remove_file(cache_root_dir().join(format!("{}.override", footer.manifest.bundle_id)));
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp_dir);
}
