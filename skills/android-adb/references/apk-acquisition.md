# Getting the target APK

## Plain HTTP mirrors are bot-gated

Do not spend a run scraping APK mirrors with curl. When last tried (2026-11),
apkmirror, apkpure and apkfab answered with Cloudflare interstitials, apkcombo's
downloader sat behind Turnstile, and uptodown built its download link
client-side, absent from the served HTML. A challenge is a `captcha-policy`
event to recover from, never a thing to bypass. Two runs lost 30 minutes this
way and still got only a narrow ChromeOS variant.

## Routes that work

1. **Owned emulator (preferred).** If the app is already installed, load
   `apk-testing` first; that copy is often weeks old. Install or update it
   through Aurora Store on Ryushe's emulator (it downloads from Google Play; the
   emulator has no Play Store app). If a Google account is needed, use an owned
   test one. Then pull every split:

   ```bash
   adb -s <selected-serial> shell pm path <package>       # base.apk plus split_config.*.apk
   adb -s <selected-serial> pull <each-listed-path> <task-scratch>/apk/
   ```

   Keep all splits together; the base APK alone can lack native libraries or
   resources. Store the files through `bounty-storage`, not in Shared.
2. **Provisioned browser.** When no emulator transport is available, lease a
   browser through `chromium-test` and download from a mirror by normal browser
   use, following `captcha-policy` for any challenge.

If neither route is available on this host, record the packet as `blocked` with
that prerequisite. Do not fall back to mirror scraping.

## Check the signer before trusting a mirror copy

A mirror build may be repackaged. Compare its signing certificate with the
vendor's published Digital Asset Links:

```bash
apksigner verify --print-certs base.apk      # or: keytool -printcert -jarfile base.apk
# SHA-256 digest of the signer certificate
```

Then read `https://<vendor-domain>/.well-known/assetlinks.json` (within program
scope and rate rules) and find the entry whose `package_name` matches. Its
`sha256_cert_fingerprints` must include that digest. A match means the vendor
signed the build. A mismatch means do not analyze it as the vendor's app. A
missing assetlinks file leaves the build unverified, not proven fake. A
Play-installed, emulator-pulled APK does not need this check.
