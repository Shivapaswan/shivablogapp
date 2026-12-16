
## Automatic Android APK/AAB build with GitHub Actions

This repository contains a native Android project in `/android`. The workflow at `.github/workflows/android-build.yml` builds a debug APK and debug AAB in GitHub Actions. It uses Java 17, Android SDK 35, and Gradle 8.9.

### How to build
1. Create a GitHub repository and upload the complete contents of this ZIP (keep the `android/` and `.github/` folders at the repository root).
2. Open the repository's **Actions** tab.
3. Select **Build Shiva Blog Android APK and AAB**, then click **Run workflow**. A push to `main` or `master` that changes Android files also starts a build.
4. When the run finishes successfully, open the run and download the `shiva-blog-android-debug` artifact. It contains the debug APK and debug AAB.

### Important
- The APK is a debug build for testing and can be installed on Android devices.
- The debug AAB is for build verification/testing; it is **not** a Play Store upload bundle. Google Play publication requires a release AAB signed with your own upload key. Keep the keystore and passwords private in GitHub Actions Secrets; never commit them to the repository.
- This workflow does not include Firebase `google-services.json`. The Android Gradle project applies the Google Services plugin only when that file exists. Firebase features that require a real Firebase project need the matching configuration file and Firebase Console setup.
- This workflow compiles the native project under `/android`; it does not build the separate Flutter project under `/flutter_app`.
