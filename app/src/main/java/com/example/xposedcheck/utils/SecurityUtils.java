package com.example.xposedcheck.utils;

import android.content.Context;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;

/**
 * Shared security and shell utilities for APK operations.
 * Centralizes path validation and shell command execution.
 */
public class SecurityUtils {
    private static final String TAG = "SecurityUtils";

    /**
     * Safe APK path validation to prevent command injection and path traversal.
     *
     * Security rules:
     * 1. Must start with /data/app/ (Android app installation directory)
     * 2. Must end with .apk
     * 3. No dangerous characters: ', $, |, ;, &, `, \n, \r
     * 4. No path traversal (..)
     * 5. No null bytes
     *
     * @param path The path to validate
     * @return true if path is safe, false otherwise
     */
    public static boolean isSafeApkPath(String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }

        // Must start with /data/app/ (Android app installation directory)
        if (!path.startsWith("/data/app/")) {
            Log.e(TAG, "Path not in /data/app/: " + path);
            return false;
        }

        // Must end with .apk
        if (!path.endsWith(".apk")) {
            Log.e(TAG, "Path not ending with .apk: " + path);
            return false;
        }

        // Check dangerous characters: ', $, |, ;, &, `
        for (char c : "'$|;&`".toCharArray()) {
            if (path.indexOf(c) >= 0) {
                Log.e(TAG, "Path contains dangerous char '" + c + "': " + path);
                return false;
            }
        }

        // Check newline and carriage return (actual control characters)
        if (path.indexOf('\n') >= 0 || path.indexOf('\r') >= 0) {
            Log.e(TAG, "Path contains newline/CR character: " + path);
            return false;
        }

        // Check path traversal
        if (path.contains("..")) {
            Log.e(TAG, "Path contains path traversal: " + path);
            return false;
        }

        // Check null byte injection
        if (path.indexOf('\0') >= 0) {
            Log.e(TAG, "Path contains null byte: " + path);
            return false;
        }

        return true;
    }

    /**
     * Get real file size using shell command (bypasses Java hooks).
     * LSPatch hooks File.length(), RandomAccessFile.length() etc.
     * Shell uses native Linux syscalls that can't be hooked from Java.
     * Prefer stat, fallback to ls -l.
     *
     * @param filePath The file path to get size for
     * @return File size in bytes, or 0 on failure
     */
    public static long getRealFileSizeFromShell(String filePath) {
        // Validate path before executing shell command
        if (!isSafeApkPath(filePath)) {
            Log.e(TAG, "Unsafe file path rejected for shell size: " + filePath);
            return 0;
        }

        // Method 1: 'stat -c %s' (preferred)
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"stat", "-c", "%s", filePath});
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();

            boolean completed = process.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
            if (!completed) {
                Log.w(TAG, "stat command timed out for: " + filePath);
                process.destroyForcibly();
                return 0;
            }

            if (line != null) {
                try {
                    long size = Long.parseLong(line.trim());
                    if (size > 0) {
                        Log.d(TAG, "Parsed file size from stat: " + size + " bytes");
                        return size;
                    }
                } catch (NumberFormatException e) {
                    Log.d(TAG, "stat output parse failed: " + line + ", falling back to ls -l");
                }
            }
        } catch (Exception e) {
            Log.d(TAG, "stat command failed, falling back to ls -l: " + e.getMessage());
        }

        // Method 2: fallback to 'ls -l' parsing
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"ls", "-l", filePath});
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();

            boolean completed = process.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
            if (!completed) {
                Log.w(TAG, "ls -l command timed out for: " + filePath);
                process.destroyForcibly();
                return 0;
            }

            if (line != null) {
                String[] parts = line.trim().split("\\s+");
                for (int i = 4; i < parts.length - 3; i++) {
                    try {
                        long size = Long.parseLong(parts[i]);
                        if (size > 0) {
                            Log.d(TAG, "Parsed file size from ls -l: " + size + " bytes");
                            return size;
                        }
                    } catch (NumberFormatException ignored) {}
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to get file size from shell ls -l", e);
        }
        return 0;
    }

    /**
     * Get real APK path, bypassing potential NPatch/LSPatch hooks.
     * Uses /proc/self/maps to find the actual loaded APK path.
     *
     * @param context Application context
     * @return Real APK path, or null if not found
     */
    public static String getRealApkPath(Context context) {
        // Method 1: Get real path from /proc/self/maps (most reliable)
        String realPath = getRealApkPathFromProcMaps();
        if (realPath != null && !realPath.contains("/cache/npatch/") && !realPath.contains("/cache/lspatch/")) {
            Log.i(TAG, "Got real APK path from /proc/self/maps: " + realPath);
            return realPath;
        }

        // Method 2: Use pm path command
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"pm", "path", context.getPackageName()});
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();

            boolean completed = process.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
            if (!completed) {
                Log.w(TAG, "pm path command timed out");
                process.destroyForcibly();
            } else if (line != null && line.startsWith("package:")) {
                String path = line.substring(8);
                Log.i(TAG, "Got APK path from pm command: " + path);
                return path;
            }
        } catch (Exception e) {
            Log.e(TAG, "pm path command failed", e);
        }

        // Method 3: Use sourceDir
        try {
            String sourceDir = context.getApplicationInfo().sourceDir;
            if (sourceDir != null && !sourceDir.contains("origin.apk")) {
                return sourceDir;
            }
        } catch (Exception e) {
            Log.e(TAG, "getApplicationInfo failed", e);
        }

        // Method 4: Use getPackageCodePath
        return context.getPackageCodePath();
    }

    /**
     * Get real APK path from /proc/self/maps.
     * This is the most reliable method to bypass patch framework hooks.
     */
    private static String getRealApkPathFromProcMaps() {
        try {
            BufferedReader reader = new BufferedReader(new java.io.FileReader("/proc/self/maps"));
            String line;
            java.util.List<String> foundPaths = new java.util.ArrayList<>();

            while ((line = reader.readLine()) != null) {
                if (line.contains("base.apk")) {
                    int pathStart = line.indexOf("/");
                    if (pathStart > 0) {
                        String path = line.substring(pathStart).trim();
                        int apkEnd = path.indexOf("base.apk") + "base.apk".length();
                        if (apkEnd > 0) {
                            String apkPath = path.substring(0, apkEnd);
                            if (!foundPaths.contains(apkPath)) {
                                foundPaths.add(apkPath);
                                Log.d(TAG, "Found APK in maps: " + apkPath);
                            }
                        }
                    }
                }
            }
            reader.close();

            // Prefer paths not in npatch/lspatch cache
            for (String path : foundPaths) {
                if (!path.contains("/cache/npatch/") &&
                    !path.contains("/cache/lspatch/") &&
                    new File(path).exists()) {
                    return path;
                }
            }

            // If only cache paths found
            if (!foundPaths.isEmpty()) {
                return foundPaths.get(0);
            }

        } catch (Exception e) {
            Log.e(TAG, "Failed to read /proc/self/maps", e);
        }
        return null;
    }

    /**
     * Read bytes from file via shell dd command with timeout.
     * Uses dd + base64 to bypass all Java file hooks.
     *
     * @param filePath File path to read from
     * @param offset Byte offset to start reading
     * @param count Number of bytes to read
     * @return Byte array read, or null on failure
     */
    public static byte[] readBytesViaShell(String filePath, long offset, int count) {
        try {
            // Security check: validate path
            if (!isSafeApkPath(filePath)) {
                Log.e(TAG, "Unsafe file path rejected: " + filePath);
                return null;
            }

            // Validate offset and count
            if (offset < 0 || count <= 0 || count > 10000000) {
                Log.e(TAG, "Invalid offset/count: offset=" + offset + ", count=" + count);
                return null;
            }

            // Use ProcessBuilder for safe execution
            ProcessBuilder pb = new ProcessBuilder(
                "sh", "-c",
                "dd if='" + filePath + "' bs=1 skip=" + offset + " count=" + count + " 2>/dev/null | base64"
            );
            pb.redirectErrorStream(false);
            Process process = pb.start();

            StringBuilder base64Builder = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    base64Builder.append(line);
                }
            }

            // Wait with timeout (30 seconds)
            boolean completed = process.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
            if (!completed) {
                Log.w(TAG, "dd command timed out for: " + filePath);
                process.destroyForcibly();
                return null;
            }

            if (process.exitValue() != 0) {
                Log.e(TAG, "dd command failed with exit code " + process.exitValue());
                return null;
            }

            String base64Data = base64Builder.toString().trim();
            if (base64Data.isEmpty()) {
                Log.e(TAG, "No output from dd command");
                return null;
            }

            return android.util.Base64.decode(base64Data, android.util.Base64.DEFAULT);

        } catch (Exception e) {
            Log.e(TAG, "Error reading bytes via shell dd", e);
            return null;
        }
    }
}