use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use dappi::{CooldownStore, Error, UpdateLock, due_for_check, swap_binaries_transactional};

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dappi-apply-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn multi_binary_transactional_swap_refuses_dirs_and_rolls_back_mid_commit() {
    let dir = temp_test_dir("multi-swap");
    let app = dir.join("clept");
    let win = dir.join("clept-window");
    let app_new = dir.join("clept.new");
    let win_new = dir.join("clept-window.new");

    fs::write(&app, b"old-tray-v1").unwrap();
    fs::write(&win, b"old-window-v1").unwrap();
    fs::write(&app_new, b"new-tray-v2").unwrap();
    fs::write(&win_new, b"new-window-v2").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&win, fs::Permissions::from_mode(0o755)).unwrap();
    }

    swap_binaries_transactional(&[
        (app.clone(), app_new.clone()),
        (win.clone(), win_new.clone()),
    ])
    .unwrap();

    assert_eq!(fs::read(&app).unwrap(), b"new-tray-v2");
    assert_eq!(fs::read(&win).unwrap(), b"new-window-v2");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(fs::metadata(&app).unwrap().permissions().mode() & 0o100, 0);
        assert_ne!(fs::metadata(&win).unwrap().permissions().mode() & 0o100, 0);
        assert!(!dir.join("clept.old").exists());
        assert!(!dir.join("clept-window.old").exists());
    }

    // 1. Pre-flight refusal: a directory target must be rejected before touching any file.
    let app_v3 = dir.join("clept.v3");
    let win_v3 = dir.join("clept-window.v3");
    let dir_target = dir.join("blocked-dir");
    fs::write(&app_v3, b"v3-never-installed").unwrap();
    fs::write(&win_v3, b"v3-window").unwrap();
    fs::create_dir(&dir_target).unwrap();
    let dir_err = swap_binaries_transactional(&[
        (app.clone(), app_v3.clone()),
        (dir_target.clone(), win_v3.clone()),
    ]);
    assert!(matches!(dir_err, Err(Error::InvalidConfig(_))));
    assert_eq!(fs::read(&app).unwrap(), b"new-tray-v2");

    // 2. Mid-transaction rollback: step 1 swaps `app`, then step 2 fails renaming into a
    // non-existent directory -> step 1 MUST roll back and restore `app` intact.
    let nonexistent_target = dir.join("missing-subdir").join("clept-window");
    let rollback_err = swap_binaries_transactional(&[
        (app.clone(), app_v3.clone()),
        (nonexistent_target, win_v3.clone()),
    ]);
    assert!(rollback_err.is_err());
    assert_eq!(fs::read(&app).unwrap(), b"new-tray-v2");
    assert_eq!(fs::read(&app_v3).unwrap(), b"v3-never-installed");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_lock_enforces_exclusivity_and_cooldown_handles_clock_skew() {
    let dir = temp_test_dir("lock-cooldown");
    let lock_path = dir.join("update.lock");

    let first = UpdateLock::acquire(&lock_path).unwrap();
    assert!(matches!(
        UpdateLock::acquire(&lock_path),
        Err(Error::AlreadyInProgress)
    ));
    drop(first);
    assert!(UpdateLock::acquire(&lock_path).is_ok());

    let store = CooldownStore::new(dir.join("update-check"));
    assert_eq!(store.last_attempt(), 0);
    assert!(store.is_due(1_700_000_000, 86_400));

    store.record_attempt(1_700_000_000).unwrap();
    assert_eq!(store.last_attempt(), 1_700_000_000);
    assert!(!store.is_due(1_700_086_399, 86_400));
    assert!(store.is_due(1_700_086_400, 86_400));
    assert!(!due_for_check(1_699_999_000, 1_700_000_000, 86_400));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(unix, feature = "tray-ipc"))]
#[test]
fn unix_tray_ipc_coordinates_live_and_missing_trays() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use dappi::ipc::{
        TrayDispatch, TrayIpcConfig, remove_tray_socket, request_tray_update, start_tray_ipc,
    };
    use dappi::{Release, Version};

    let dir = temp_test_dir("ipc");
    let cfg = TrayIpcConfig {
        app_id: "demo".into(),
        state_dir: dir.clone(),
        releases_page_url: "https://github.com/Microck/demo/releases".into(),
        allowed_download_prefixes: vec![
            "https://github.com/Microck/demo/releases/download/".into(),
        ],
        allow_prerelease: false,
        max_asset_bytes: 16 * 1024 * 1024,
    };
    let release = Release {
        version: Version::parse("0.2.0").unwrap(),
        tag: "v0.2.0".into(),
        notes_url: "https://github.com/Microck/demo/releases/tag/v0.2.0".into(),
        manifest: None,
    };

    assert_eq!(
        request_tray_update(&cfg, &release, Duration::from_millis(50)),
        TrayDispatch::NoTray
    );

    let tray_lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("tray.lock"))
        .unwrap();
    tray_lock.try_lock().unwrap();
    assert!(matches!(
        request_tray_update(&cfg, &release, Duration::from_millis(120)),
        TrayDispatch::Error(_)
    ));

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = calls.clone();
    start_tray_ipc(cfg.clone(), move |req| {
        let n = calls_cb.fetch_add(1, Ordering::SeqCst);
        assert_eq!(req.release.version, Version::parse("0.2.0").unwrap());
        if n == 0 {
            req.reply(Ok(()));
        } else {
            req.reply(Err("busy"));
        }
    })
    .unwrap();

    assert_eq!(
        request_tray_update(&cfg, &release, Duration::from_millis(250)),
        TrayDispatch::Completed
    );
    assert_eq!(
        request_tray_update(&cfg, &release, Duration::from_millis(250)),
        TrayDispatch::Error("busy".into())
    );

    {
        use std::os::unix::fs::PermissionsExt;
        let sock = dir.join("tray.sock");
        if sock.exists() {
            fs::set_permissions(&sock, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(matches!(
                request_tray_update(&cfg, &release, Duration::from_millis(100)),
                TrayDispatch::Error(_)
            ));
        }
    }

    remove_tray_socket(&cfg);
    drop(tray_lock);
    assert_eq!(
        request_tray_update(&cfg, &release, Duration::from_millis(50)),
        TrayDispatch::NoTray
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn unix_swaps_leave_user_backups_intact() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_test_dir("unix-backup");
    let app = dir.join("app");
    let staged = dir.join("staged");
    let backup = dir.join("app.old");
    fs::write(&app, b"original").unwrap();
    fs::set_permissions(&app, fs::Permissions::from_mode(0o751)).unwrap();
    fs::write(&backup, b"personal").unwrap();
    fs::write(&staged, b"updated").unwrap();
    swap_binaries_transactional(&[(app.clone(), staged.clone())]).unwrap();
    assert_eq!(fs::read(&app).unwrap(), b"updated");
    assert_eq!(
        fs::metadata(&app).unwrap().permissions().mode() & 0o777,
        0o751
    );
    assert_eq!(fs::read(&backup).unwrap(), b"personal");

    fs::write(&staged, b"next").unwrap();
    let helper = dir.join("helper.new");
    fs::write(&helper, b"helper").unwrap();
    swap_binaries_transactional(&[(app, staged), (dir.join("helper"), helper)]).unwrap();
    assert_eq!(fs::read(backup).unwrap(), b"personal");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    fs::remove_dir_all(dir).unwrap();
}
