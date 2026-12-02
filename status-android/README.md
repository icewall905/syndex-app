# tdgs Status for Android

Native app (Kotlin + Compose) by TDGS Studios for a **Syndex public status page** (e.g. https://status.example.net).
Syndex is a syndicate of AI agents that keeps your infrastructure in order, plus an index (the CMDB) that gives you the
complete overview ([main README](../README.md)); its hub also serves a public status page (`hub/static/status.html` +
`sql/status.sql`) whose incidents the Syndex Status agent writes. This app shows that page. Package `dk.tdgs.status`,
separate from the Syndex app ([android/README.md](../android/README.md)).

- **Status screen**: overall state, what needs attention, recent incidents with their full timeline (Investigating →
  Identified → Resolved, as posted by the Syndex Status agent), core systems, every service with a 30-day uptime strip,
  search, pull to refresh, refreshes every 30 s while open. Tapping a service opens it.
- **Notifications**: a background check every 15 minutes (WorkManager) notifies when an incident opens, its cause is
  identified, or it resolves. First run only remembers; nothing old is announced.
- **Widget**: overall state, what is affected and when it was last checked. Grey when the last check is over 45 min old.
- **No sign-in**: reads the public `GET /api/status`. The address can be changed in Settings; it must be reachable
  from the phone (if your status hostname only resolves on your home network, use a VPN).

## Install with Obtainium (official builds)

CI (`.github/workflows/status-android.yml`) publishes `status-v1.0.<commit count>` as a **pre-release** with
`tdgs-status-<version>.apk`. In Obtainium add `https://github.com/icewall905/syndex-app`, turn on **Include
prereleases**, and set **Filter release titles by regular expression** to `^tdgs Status`. (Give the Syndex app's
entry the filter `^Syndex`.) Official builds start with the example URL; enter your status page in Settings.

## Build your own (fork + CI)

1. Fork the repo on GitHub and enable Actions.
2. Optional: set the repository **variable** `STATUS_DEFAULT_URL` to your status page URL. It becomes the address a
   fresh install starts with (`DEFAULT_URL` in `app/build.gradle.kts`); without it the build uses
   `https://status.example.net`.
3. Add the signing **secrets** (the same keystore as the Syndex app; how to make one: [android/README.md](../android/README.md#build-your-own-fork--ci)):
   `ANDROID_KEYSTORE_BASE64` (base64 of the `.jks`), `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`,
   `ANDROID_KEY_PASSWORD`. Keep the keystore: an APK signed with another key will not install as an update.
4. Push to `main` with a change under `status-android/` (or run the workflow by hand). Without the secrets CI runs the
   unit tests and a debug build but publishes nothing.

## Build locally

```bash
cd status-android
./gradlew :app:testDebugUnitTest assembleDebug
STATUS_DEFAULT_URL=https://status.example.net ./gradlew assembleRelease   # signed if keystore.properties exists
```

Release signing uses `keystore.properties` (git-ignored) in `status-android/`: `storeFile`, `storePassword`,
`keyAlias`, `keyPassword`. CI writes it from the secrets above.
