[![Build](https://github.com/kost/NetworkMapper/actions/workflows/build.yml/badge.svg)](https://github.com/kost/NetworkMapper/actions/workflows/build.yml)

# NetworkMapper
Android frontend for Nmap Security Scanner

Network Mapper is an Android frontend for the well-known Nmap scanner. It ships pre-compiled `nmap`, `ncat`, and `nping` binaries (with static OpenSSL) and the Nmap data directory (`nmap-services`, NSE scripts, `nselib`, etc.) directly inside the APK—no external download required.

Supported Android ABIs (16 KB ELF page-aligned): `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `x86`.

Network Mapper is released under open source license and source is available on GitHub.

# Build

Requirements:
- JDK 17 or newer (21 recommended)
- Android SDK with platform 36
- Android NDK 27 (e.g. `27.2.12479018`) and standard Unix build tools (`make`, `perl`, `curl`, `tar`, `bzip2`)

The Gradle wrapper downloads the correct Gradle version automatically.

1. Cross-compile `nmap`, `ncat`, and `nping` for all supported ABIs and bundle data assets:

    ANDROID_HOME=/opt/Android/Sdk ./scripts/build-nmap.sh

   This populates `app/src/main/jniLibs/<abi>/lib{nmap,ncat,nping}.so` and `app/src/main/assets/nmap/`.

2. Build the debug APK:

    ANDROID_HOME=/opt/Android/Sdk ./gradlew assembleDebug

To build a release bundle for Google Play:

    make bundle

To build a **signed** release bundle (`app/build/outputs/bundle/release/app-release.aab`), add your upload keystore properties to `~/.gradle/gradle.properties` (or an untracked `keystore.properties` / env vars):

    NETWORKMAPPER_STORE_FILE=/path/to/upload.jks
    NETWORKMAPPER_STORE_PASSWORD=...
    NETWORKMAPPER_KEY_ALIAS=...
    # Optional (defaults to NETWORKMAPPER_STORE_PASSWORD):
    # NETWORKMAPPER_KEY_PASSWORD=...

Then run:

    make bundle-signed

You can check all available `make` targets with `make help`, or Gradle tasks with:

    ANDROID_HOME=/opt/Android/Sdk ./gradlew tasks

# License

This project is dual licensed under GPL v2 or higher and Nmap Public License. By contributing to this project (issuing pull request, sending patches, ...) you agree to transfer all your rights to the author of this project. Your credits and contribution will be documented and appreciated. We just don't want to have any licensing issues stopping us in technological advancements of this project.

# Credits

Original author: Vlatko Kosturjak

Contributions (Thank you!):

- Dinko Korunic

# Donate

[![Flattr this git repo](http://api.flattr.com/button/flattr-badge-large.png)](https://flattr.com/submit/auto?user_id=kost&url=https://github.com/kost/NetworkMapper&title=Network Mapper&language=&tags=github&category=software)
