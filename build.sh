#!/bin/bash
# BioVault — zero-Gradle fleet build (aapt2 / javac / d8 / apksigner).
# The manifest carries the version (1.2 / code 3); this script adds none.
# Signing: KEYSTORE_PATH if it stands, else a local debug keystore
# (minted once in $HOME, then reused — never a fresh key per build).
set -e
cd "$(dirname "$0")"
ROOT=$(pwd)
SRC=$ROOT/app/src/main

# Locate the Android SDK
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  for d in "$HOME/android-sdk" "$HOME/Android/Sdk" /usr/lib/android-sdk; do
    [ -d "$d/platforms" ] && SDK="$d" && break
  done
fi
[ -n "$SDK" ] || { echo "Android SDK not found - set ANDROID_HOME."; exit 1; }
BT="$SDK/build-tools/34.0.0"
[ -d "$BT" ] || BT=$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)
ANDROID_JAR=$(ls "$SDK"/platforms/android-34/android.jar 2>/dev/null || ls "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)
echo "SDK: $SDK"
echo "build-tools: $BT"

B=$ROOT/build
rm -rf "$B"
mkdir -p "$B/classes" "$B/dex" "$B/gen"

# 1. Resources + link (launcher icon resources; the UI is built in code)
"$BT/aapt2" compile --dir "$SRC/res" -o "$B/compiled-res.zip"
"$BT/aapt2" link -o "$B/base.apk" \
  -I "$ANDROID_JAR" \
  --java "$B/gen" \
  --min-sdk-version 29 --target-sdk-version 34 \
  --manifest "$SRC/AndroidManifest.xml" \
  "$B/compiled-res.zip"

# 2. javac - framework APIs only (BiometricPrompt, KeyStore, org.json)
javac -encoding UTF-8 -source 17 -target 17 \
  -cp "$ANDROID_JAR" \
  -d "$B/classes" \
  $(find "$SRC/java" "$B/gen" -name "*.java")

# 3. d8 -> classes.dex at the package root
"$BT/d8" --min-api 29 --output "$B/dex" $(find "$B/classes" -name "*.class")
cp "$B/base.apk" "$B/app-unsigned.apk"
( cd "$B" && zip -j -q app-unsigned.apk dex/classes.dex )
"$BT/zipalign" -f -p 4 "$B/app-unsigned.apk" "$B/app-aligned.apk"

# 4. Sign - one fixed key, so every build updates the last in place
KS="${KEYSTORE_PATH:-$HOME/debug.keystore}"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=BioVault Debug,O=Bain Amigo,C=US"
  echo "Minted a local debug keystore: $KS"
fi
"$BT/apksigner" sign \
  --ks "$KS" \
  --ks-pass pass:"${KEYSTORE_PASS:-android}" \
  --key-pass pass:"${KEY_PASS:-${KEYSTORE_PASS:-android}}" \
  --ks-key-alias "${KEY_ALIAS:-androiddebugkey}" \
  --out "$ROOT/BioVault.apk" "$B/app-aligned.apk"
echo "built: BioVault.apk"
