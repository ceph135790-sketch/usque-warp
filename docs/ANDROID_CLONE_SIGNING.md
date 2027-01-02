# Persistent signing for the Redmi 2 clone

The test clone keeps the existing application ID:

`io.github.georgexie2333.usque.redmi2clone`

It is intentionally different from the upstream application's ID. All successive test APKs must use the same dedicated certificate so Android accepts them as in-place updates and retains app data.

## One-time key creation

Create a dedicated key on a trusted Windows machine. Do not reuse the official Usque release key and do not commit the keystore.

```powershell
keytool -genkeypair -v -keystore E:\adb\usque-redmi2-clone.jks -storetype JKS -alias usque-redmi2-clone -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=Usque Redmi 2 Clone, O=Usque Development, C=XX"
```

Record the SHA-256 certificate fingerprint:

```powershell
keytool -list -v -keystore E:\adb\usque-redmi2-clone.jks -alias usque-redmi2-clone
```

Use the SHA-256 fingerprint without colons as the GitHub Environment variable `ANDROID_CLONE_SIGNER_SHA256`.

## GitHub Actions environment

Create the environment `redmi2-clone-signing` in repository Settings → Environments. Protect it with required reviewers if available. Add these environment secrets:

- `ANDROID_CLONE_KEYSTORE_BASE64` — Base64 of the JKS file
- `ANDROID_CLONE_STORE_PASSWORD` — keystore password
- `ANDROID_CLONE_KEY_ALIAS` — `usque-redmi2-clone`
- `ANDROID_CLONE_KEY_PASSWORD` — key password

For the Base64 value:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("E:\adb\usque-redmi2-clone.jks")) | Set-Clipboard
```

Add the environment variable `ANDROID_CLONE_SIGNER_SHA256` with the fingerprint from `keytool`. The workflow independently verifies the APK signer against this fingerprint before publishing.

## Build

Select the `feature/region-handoff-stage1` branch in Actions → **Android clone — permanently signed test APK**, tick the confirmation input and run it. The workflow is deliberately restricted to that branch and uses the protected environment. It will fail closed if any signing input is missing or if the resulting certificate differs from the pinned fingerprint.

The pull-request Build workflow continues to use a disposable CI-only signer. Its APK is for packaging validation only and is not update-compatible with the permanent clone. Install only the artifact from the permanently signed workflow when testing upgrade persistence.

## Android log storage

The readable log is written to the app-specific external-files directory as `UsqueClone/connection-detail.txt`. Android does not require `READ_EXTERNAL_STORAGE` or `WRITE_EXTERNAL_STORAGE` for an app to read and write its own `getExternalFilesDir()` directory, including on Android 15. Adding broad storage permissions would not grant access to arbitrary shared storage on current Android versions and is unnecessary for this path. The file is removed by Android when the clone is uninstalled.
