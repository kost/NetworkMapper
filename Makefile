# NetworkMapper Makefile

GRADLE    ?= ./gradlew
SDK_DIR   ?= $(or $(ANDROID_HOME),$(ANDROID_SDK_ROOT),$(shell sed -n 's/^sdk\.dir=//p' local.properties 2>/dev/null | tr -d '\r' | head -n 1),$(HOME)/Android/Sdk)
ADB       ?= $(if $(wildcard $(SDK_DIR)/platform-tools/adb),$(SDK_DIR)/platform-tools/adb,adb)
ADB_FLAGS ?=

APP_ID              := org.kost.nmap.android.networkmapper
MAIN_ACT            := $(APP_ID)/.MainActivity
VERSION             ?= v$(shell sed -n 's/^[[:space:]]*versionName[[:space:]]*"\([^"]*\)".*/\1/p' app/build.gradle | head -n 1)
DIST_DIR            ?= dist
DEBUG_APK           := app/build/outputs/apk/debug/app-debug.apk
RELEASE_APK_SIGNED  := app/build/outputs/apk/release/app-release.apk
RELEASE_APK_UNSIGNED := app/build/outputs/apk/release/app-release-unsigned.apk
RELEASE_AAB         := app/build/outputs/bundle/release/app-release.aab

NMAP_OUTPUTS := \
	app/src/main/jniLibs/arm64-v8a/libnmap.so \
	app/src/main/jniLibs/arm64-v8a/libncat.so \
	app/src/main/jniLibs/arm64-v8a/libnping.so \
	app/src/main/jniLibs/armeabi-v7a/libnmap.so \
	app/src/main/jniLibs/armeabi-v7a/libncat.so \
	app/src/main/jniLibs/armeabi-v7a/libnping.so \
	app/src/main/jniLibs/x86_64/libnmap.so \
	app/src/main/jniLibs/x86_64/libncat.so \
	app/src/main/jniLibs/x86_64/libnping.so \
	app/src/main/jniLibs/x86/libnmap.so \
	app/src/main/jniLibs/x86/libncat.so \
	app/src/main/jniLibs/x86/libnping.so \
	app/src/main/assets/nmap/nmap-data.zip \
	app/src/main/assets/nmap/nmap-version.txt

.DEFAULT_GOAL := apk

.PHONY: all help ensure-nmap nmap apk debug release release-signed bundle aab bundle-signed aab-signed dist test android-test lint check install run logcat clean distclean

all: apk

help: ## Show available targets
	@echo "NetworkMapper build targets:"
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-15s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

ensure-nmap:
	@for f in $(NMAP_OUTPUTS); do \
		if [ ! -f "$$f" ]; then \
			./scripts/build-nmap.sh; \
			break; \
		fi; \
	done

nmap: ## Cross-compile nmap, ncat, nping (NDK 27, 16 KB-aligned) and bundle assets
	./scripts/build-nmap.sh

apk: ensure-nmap ## Build debug APK (runs build-nmap.sh if binaries/assets are missing)
	$(GRADLE) assembleDebug

debug: apk ## Alias for apk

release: ensure-nmap ## Build release APK (signed if signing properties are configured)
	$(GRADLE) assembleRelease

release-signed: ensure-nmap ## Build signed release APK (requires NETWORKMAPPER_STORE_* properties)
	$(GRADLE) assembleRelease -PrequireSigning=true

bundle: ensure-nmap ## Build release Android App Bundle (.aab)
	$(GRADLE) bundleRelease

aab: bundle ## Alias for bundle

bundle-signed: ensure-nmap ## Build signed release Android App Bundle (.aab) (requires NETWORKMAPPER_STORE_* properties)
	$(GRADLE) bundleRelease -PrequireSigning=true

aab-signed: bundle-signed ## Alias for bundle-signed

dist: ensure-nmap ## Build unsigned & signed release APK/AAB into dist/ (networkmapper-<version>-{unsigned,signed}.{apk,aab})
	@rm -rf $(DIST_DIR)
	@mkdir -p $(DIST_DIR)
	$(GRADLE) assembleRelease bundleRelease -PdisableSigning=true
	cp $(RELEASE_APK_UNSIGNED) $(DIST_DIR)/networkmapper-$(VERSION)-unsigned.apk
	cp $(RELEASE_AAB) $(DIST_DIR)/networkmapper-$(VERSION)-unsigned.aab
	$(GRADLE) assembleRelease bundleRelease -PrequireSigning=true
	cp $(RELEASE_APK_SIGNED) $(DIST_DIR)/networkmapper-$(VERSION)-signed.apk
	cp $(RELEASE_AAB) $(DIST_DIR)/networkmapper-$(VERSION)-signed.aab
	@ls -lh $(DIST_DIR)

test: ## Run JVM unit tests
	$(GRADLE) testDebugUnitTest

android-test: ensure-nmap ## Run instrumentation tests on connected device/emulator
	$(GRADLE) connectedDebugAndroidTest

lint: ensure-nmap ## Run Android lint
	$(GRADLE) lintDebug

check: ensure-nmap ## Run unit tests, build debug APK, release AAB, and run lint (CI target)
	$(GRADLE) testDebugUnitTest assembleDebug bundleRelease lintDebug

install: apk ## Build and install debug APK to connected device/emulator
	$(ADB) $(ADB_FLAGS) install -r $(DEBUG_APK)

run: install ## Build, install, and launch NetworkMapper on device/emulator
	$(ADB) $(ADB_FLAGS) shell am start -n $(MAIN_ACT)

logcat: ## Stream NetworkMapper logcat output
	$(ADB) $(ADB_FLAGS) logcat -s NetworkMapper

clean: ## Clean Gradle build outputs and dist/
	$(GRADLE) clean
	rm -rf $(DIST_DIR)

distclean: clean ## Clean Gradle outputs plus native build cache, jniLibs, and bundled assets
	rm -rf .nmap-build app/src/main/jniLibs app/src/main/assets/nmap
