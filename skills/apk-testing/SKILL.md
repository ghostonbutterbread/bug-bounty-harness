---
name: apk-testing
description: "Use when testing a mobile app or APK: newest build first, when to keep an old one, what to load."
---

# APK Testing

- **What:** The pointers to have in mind whenever we test a mobile app.
- **When:** Any time the target is an APK or a mobile app, and again right before
  a finding from one gets submitted.
- **How:** Get on the newest build, test, then prove the bug on that build. It's
  written for Android; the same rules go for iOS.

**Next:** once a bug reproduces on the current build, load
`desktop-mobile-amplifier-policy` to decide if it's reportable.

## Start on the newest build

A bug that only exists in an old build is usually one they already fixed. So
these two checks are required:

1. **Before you start.** Don't trust the copy that's already on the emulator or
   in the program's folder. It's often weeks old.
2. **The day you submit.** Many apps ship weekly, so the build you started on
   may be old by now. If it is, update and reproduce the bug again.

```bash
# App on the emulator
bbh skills/apk-testing/scripts/app_version_check.py <package> --serial <selected-serial>
# APK on disk, or an iOS app: say which version you have
bbh skills/apk-testing/scripts/app_version_check.py <package-or-app-store-number> --have 2.385.0
```

The last line says `CURRENT`, `OUTDATED` or `UNKNOWN`. `UNKNOWN` means the check
didn't work out, not that you're fine: look at the store page yourself. For an
app that's only in some countries' stores, add `--country nl`.

Put the version, versionCode and check date in the run notes, and in the
finding's `EVIDENCE.md`.

## When not to update

Hunting on an old build is fine when you have a reason. Write down which build
and why, so the next agent doesn't mistake it for current.

| Situation | What to do |
|---|---|
| You're mid-test, or something just worked | Save the evidence first, then update and try again. If the build changes halfway, you can't tell what caused the difference. |
| You need the login or app state you have now | Use it or save it first. An update can log you out or change the stored data. |
| The new build blocks you: root detection, pinning, packing, device checks | Learn the app and its API on the old build, then work the new control. |
| The old build calls older API endpoints | Keep it and capture that traffic. If the server still answers, that's live attack surface the new app doesn't show. |
| You want to see what changed | Keep both APKs and diff them. That shows quiet fixes and brand-new code. |
| The update is the test: data migration, old tokens or files that survive it | Start on the old build on purpose. |
| The program names a build, such as a beta | Test that one. Program rules win. |
| The store won't give you the newer build | Use the newest one you can get, and say so in your notes. |

## Updating

1. Save the build you have: pull every split (`android-adb`,
   `references/apk-acquisition.md`) and store it through `bounty-storage`. On
   Ryushe's emulator, going back means uninstalling, which wipes the login and
   app data.
2. The emulator is shared. Make sure no other run is in the middle of testing
   this app.
3. Open the app's page in Aurora Store and update it. Aurora downloads from
   Google Play; the emulator has no Play Store app.

   ```bash
   adb -s <selected-serial> shell am start -a android.intent.action.VIEW -d "market://details?id=<package>" -p com.aurora.store
   ```

4. Run the check again, then decode the new APK. Maps and leads from the old
   build are places to look, not facts about the new one.

## What to prove depends on where the bug is

| Where | What to prove |
|---|---|
| App code: exported component, deep link, WebView bridge, local storage | It works on the newest build. |
| Server or API | It works against the server today. The app version doesn't matter. |
| Key or secret inside the APK | The key still works today, even if the new build dropped it. |
| Web page or JS bundle the app downloads | It works on what the app loads today. Write down the bundle or build ID too. |

If it's fixed in the newest build, don't submit it as is, unless the program
says it pays for older versions. The fix is still a good lead: check it covers
every way in, whether the server still allows it, and whether the iOS app or the
vendor's other apps have it yet.

## Related skills

- If you need the emulator, a copy of the APK, or the static APK tools, load
  `android-adb`.
- If you're mapping the API behind the app, load `api-surface-mapping`.
- If you're diffing two builds to find what got fixed, load `patch-analysis`.
- If you're writing the report, load `bunny-report-and-triage`.
