# Android ADB Scripts

## `ui_dump_sanitized.py`

- **Purpose:** Dump the current Android UI hierarchy as a fixed, value-free JSON
  schema for login and UI automation, without ever emitting or storing the raw
  `uiautomator` XML.
- **Inputs:** `--serial` (the verified owned-emulator transport); optional
  `--labels` to include short labels of plain Button, ImageButton and menu-item
  nodes only (never RadioButton, ToggleButton, CompoundButton, CheckBox or
  Switch).
- **Outputs:** JSON on stdout: per node depth, class, resource ID, package,
  bounds, state booleans, `input` and `has_text`. Input nodes (EditText and
  subclasses, AutoCompleteTextView, anything password-flagged) never carry text,
  content-desc or hint. Errors go to stderr as JSON without device output.
- **Mutates:** Writes and then deletes one `/data/local/tmp/bbh-ui-<uuid>.xml`
  on the emulator (deleted even on failure); nothing on the host.
- **Example:** `bbh skills/android-adb/scripts/ui_dump_sanitized.py --serial 127.0.0.1:5555`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_android_ui_dump_sanitized.py -q`
  (device-free; adb calls are faked).
- **Owner/scope:** Android ADB skill; Ryushe's disposable emulator only.
- **Last verified:** 2026-12-10.
- **Coverage:** Input detection is by class name and the password flag. A
  custom input widget whose class names neither EditText nor
  AutoCompleteTextView and that is not password-flagged keeps only `has_text`,
  never its value. `--labels` never applies to custom views such as PIN pads.
