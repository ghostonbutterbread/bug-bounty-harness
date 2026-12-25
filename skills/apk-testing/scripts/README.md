# APK Testing Scripts

## `app_version_check.py`

- **Purpose:** Check whether the mobile app build you have is the one in the
  store today, before hunting on it or reporting from it.
- **Inputs:** An Android package, App Store number, or iOS bundle id (`--ios`);
  then `--serial` to read the installed Android build, or `--have` to give the
  version of an APK on disk or an iOS app. `--country` for regional apps.
- **Outputs:** Up to three lines on stdout: what you have, what the store has,
  and the verdict. Exit 0 `CURRENT`, 3 `OUTDATED`, 4 `UNKNOWN`.
- **Mutates:** Nothing. One `dumpsys package` read on the device and one request
  to the public Play page or iTunes lookup.
- **Example:** `bbh skills/apk-testing/scripts/app_version_check.py com.example.app --serial 127.0.0.1:5555`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_app_version_check.py -q`
  (no device or network; both are faked).
- **Owner/scope:** APK Testing skill; any program's mobile app.
- **Last verified:** 2026-12-24.
- **Coverage:** Some Play pages show no version. The check then compares your
  install date with the store's update date, which is weaker, and says so.
