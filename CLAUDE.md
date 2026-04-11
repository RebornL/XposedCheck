# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Android Xposed/LSPatch/Npatch detection app. Detects runtime tampering by comparing actual APK signature against expected values using direct APK file reading (bypasses PM hooks).

## Development Environment

- **Local**: ADB and Gradle configured
- **Test Device**: Android phone connected for debugging
- **Run/Debug**: Use standard Gradle commands via ADB
- **apksigner**: D:\Software\Android\Sdk\build-tools\36.1.0\apksigner.bat

## Test APKs

Reference APKs in `patchApk/` for signature comparison testing:
- `app-debug-538-npatched.apk` - Npatch tampered
- `base-398-lspatched.apk` - LSPatch tampered

## Architecture Notes

- Signature verification should read APK file directly (like MT Manager), not via PackageManager APIs (can be hooked)
- UI should display both PackageManager signature and actual APK signature for comparison
