# BioVault

Stores important keys, passwords, and numbers in a biometric protected app.

BioVault is a small, fully offline Android vault for the secrets a person
carries: API keys, passwords, account numbers, codes. One Java file, no
libraries, no internet permission — nothing leaves the phone.

## What it does

- **Create your vault** — the first run makes the vault and its key.
- **Add entries** — each entry is a title and a secret text
  (e.g. "Garage code", "YouTube API").
- **Search** — type to narrow the list as you type.
- **Save & Seal** — every save re-seals the whole vault, and asks for
  your fingerprint first.
- **Delete with proof** — deleting an entry, and resetting the vault,
  both require authentication. Destruction is never one careless tap.
- **Auto-lock** — leave the app and the vault locks behind you.
- **Status face** — the locked screen reports your fingerprint and face
  hardware, what is enrolled, and whether a device PIN/pattern stands.

## How it works, block by block

The vault is **one file of AES-256-GCM ciphertext** in the app's private
storage. The entries inside are plain JSON (title + secret text) — but
only inside the cipher. On disk, there is nothing readable to steal.

The AES key never leaves the **Android KeyStore**, and it is created
with `setUserAuthenticationRequired(true)`: the key itself refuses every
use until the owner authenticates. Every unlock, every save, and every
delete therefore runs inside a BiometricPrompt CryptoObject — the
prompt is not a gate in front of the vault, it is part of the key.

- `MainActivity.java` — the whole app: key creation, encrypt/decrypt
  ciphers, the biometric prompts, entry list, editor, search, reset.
- `AndroidManifest.xml` — package `com.bainamigo.biovault`,
  version 1.2 (code 3), `USE_BIOMETRIC` only, `allowBackup="false"`.

## Build it yourself

No Gradle. The fleet pipeline is aapt2 → javac → d8 → zipalign →
apksigner, driven by one script:

```
bash build.sh
```

You need a JDK 17 and an Android SDK (platform android-34,
build-tools 34.0.0). The result is `BioVault.apk`, minSdk 29,
targetSdk 34.

### Signing — the lesson this repo teaches

An Android app can only update in place when every build is signed by
**the same key**. `build.sh` therefore signs with one fixed keystore:

- `KEYSTORE_PATH` — where the keystore lives (default `$HOME/debug.keystore`,
  minted once if absent, then reused forever)
- `KEY_ALIAS` / `KEYSTORE_PASS` / `KEY_PASS` — its credentials

On GitHub, `.github/workflows/build.yml` restores that keystore from
the repository secret `KEYSTORE_B64` (the keystore file, base64) when
the secret stands. `.github/workflows/release.yml` publishes
`biovault-<tag>.apk` on `v*` tags — and **refuses to publish when
KEYSTORE_B64 is missing**, because a release signed by a fresh key
could not update the installed app. A missing signing variable breaks
the release on purpose, in the open, instead of silently breaking
every user's update.

Set the secret by importing the base64 file — never by opening the key
in an editor and pasting: a key that passes through an editor or a
clipboard can arrive clipped, and a clipped key breaks everything
downstream.

## License

See the LICENSE file in this repository.

Developed by Bain Amigo
