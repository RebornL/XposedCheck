package com.example.xposedcheck.detection;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import com.example.xposedcheck.utils.ApkSignatureReader;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Detector for LSPatch and Npatch tampering.
 * These frameworks embed original APK and configuration in the patched APK.
 */
public class PatchDetector {
    private static final String TAG = "PatchDetector";

    // LSPatch indicators
    private static final String LSPATCH_CONFIG = "assets/lspatch/config.json";
    private static final String LSPATCH_LOADER = "assets/lspatch/loader.dex";
    private static final String LSPATCH_ORIGIN = "assets/lspatch/origin.apk";
    private static final String LSPATCH_SO = "assets/lspatch/so/";

    // Npatch indicators
    private static final String NPATCH_CONFIG = "assets/npatch/config.json";
    private static final String NPATCH_LOADER = "assets/npatch/loader.dex";
    private static final String NPATCH_ORIGIN = "assets/npatch/origin.apk";
    private static final String NPATCH_SO = "assets/npatch/so/";

    public static class DetectionResult {
        public boolean isLSPatched;
        public boolean isNPatched;
        public boolean isXposedDetected;
        public String lspatchConfig;
        public String npatchConfig;
        public String originalSignatureFromConfig;
        public List<String> detectedIndicators;
        public String error;

        public boolean isTampered() {
            return isLSPatched || isNPatched || isXposedDetected;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("=== Detection Results ===\n");
            sb.append("LSPatch Detected: ").append(isLSPatched).append("\n");
            sb.append("Npatch Detected: ").append(isNPatched).append("\n");
            sb.append("Xposed Detected: ").append(isXposedDetected).append("\n");
            sb.append("Tampered: ").append(isTampered()).append("\n");

            if (!detectedIndicators.isEmpty()) {
                sb.append("\nIndicators Found:\n");
                for (String indicator : detectedIndicators) {
                    sb.append("  - ").append(indicator).append("\n");
                }
            }

            if (error != null) {
                sb.append("\nError: ").append(error).append("\n");
            }

            return sb.toString();
        }
    }

    /**
     * Detect if the app has been patched by LSPatch or Npatch
     */
    public static DetectionResult detectPatching(Context context) {
        DetectionResult result = new DetectionResult();
        result.detectedIndicators = new ArrayList<>();

        try {
            // Get real APK path, bypassing potential hooks
            String apkPath = getRealApkPath(context);
            Log.d(TAG, "Checking APK: " + apkPath);

            try (ZipFile zipFile = new ZipFile(apkPath)) {
                // Check for LSPatch
                checkLSPatch(zipFile, result);

                // Check for Npatch
                checkNpatch(zipFile, result);

                // Check for general Xposed indicators
                checkXposedIndicators(zipFile, result);
            }

        } catch (Exception e) {
            Log.e(TAG, "Error detecting patching", e);
            result.error = e.getMessage();
        }

        return result;
    }

    private static void checkLSPatch(ZipFile zipFile, DetectionResult result) {
        boolean hasConfig = false;
        boolean hasLoader = false;
        boolean hasOrigin = false;
        boolean hasSo = false;

        ZipEntry configEntry = zipFile.getEntry(LSPATCH_CONFIG);
        if (configEntry != null) {
            hasConfig = true;
            result.detectedIndicators.add("LSPatch config found: " + LSPATCH_CONFIG);

            try {
                InputStream is = zipFile.getInputStream(configEntry);
                BufferedReader reader = new BufferedReader(new InputStreamReader(is));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line);
                }
                reader.close();

                result.lspatchConfig = sb.toString();

                // Parse original signature from config
                JSONObject json = new JSONObject(sb.toString());
                if (json.has("originalSignature")) {
                    result.originalSignatureFromConfig = json.getString("originalSignature");
                    result.detectedIndicators.add("Original signature found in LSPatch config");
                }

            } catch (Exception e) {
                Log.e(TAG, "Error reading LSPatch config", e);
            }
        }

        if (zipFile.getEntry(LSPATCH_LOADER) != null) {
            hasLoader = true;
            result.detectedIndicators.add("LSPatch loader found: " + LSPATCH_LOADER);
        }

        if (zipFile.getEntry(LSPATCH_ORIGIN) != null) {
            hasOrigin = true;
            result.detectedIndicators.add("LSPatch origin APK found: " + LSPATCH_ORIGIN);
        }

        // Check for any SO files
        if (zipFile.getEntry(LSPATCH_SO + "arm64-v8a/liblspatch.so") != null ||
            zipFile.getEntry(LSPATCH_SO + "armeabi-v7a/liblspatch.so") != null ||
            zipFile.getEntry(LSPATCH_SO + "x86/liblspatch.so") != null ||
            zipFile.getEntry(LSPATCH_SO + "x86_64/liblspatch.so") != null) {
            hasSo = true;
            result.detectedIndicators.add("LSPatch native library found");
        }

        // Consider LSPatch detected if config and at least one other component exists
        result.isLSPatched = hasConfig && (hasLoader || hasOrigin || hasSo);
    }

    private static void checkNpatch(ZipFile zipFile, DetectionResult result) {
        boolean hasConfig = false;
        boolean hasLoader = false;
        boolean hasOrigin = false;
        boolean hasSo = false;

        ZipEntry configEntry = zipFile.getEntry(NPATCH_CONFIG);
        if (configEntry != null) {
            hasConfig = true;
            result.detectedIndicators.add("Npatch config found: " + NPATCH_CONFIG);

            try {
                InputStream is = zipFile.getInputStream(configEntry);
                BufferedReader reader = new BufferedReader(new InputStreamReader(is));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line);
                }
                reader.close();

                result.npatchConfig = sb.toString();

                // Parse original signature from config
                JSONObject json = new JSONObject(sb.toString());
                if (json.has("originalSignature")) {
                    result.originalSignatureFromConfig = json.getString("originalSignature");
                    result.detectedIndicators.add("Original signature found in Npatch config");
                }

            } catch (Exception e) {
                Log.e(TAG, "Error reading Npatch config", e);
            }
        }

        if (zipFile.getEntry(NPATCH_LOADER) != null) {
            hasLoader = true;
            result.detectedIndicators.add("Npatch loader found: " + NPATCH_LOADER);
        }

        if (zipFile.getEntry(NPATCH_ORIGIN) != null) {
            hasOrigin = true;
            result.detectedIndicators.add("Npatch origin APK found: " + NPATCH_ORIGIN);
        }

        // Check for any SO files
        if (zipFile.getEntry(NPATCH_SO + "arm64-v8a/libnpatch.so") != null ||
            zipFile.getEntry(NPATCH_SO + "x86_64/libnpatch.so") != null) {
            hasSo = true;
            result.detectedIndicators.add("Npatch native library found");
        }

        // Consider Npatch detected if config and at least one other component exists
        result.isNPatched = hasConfig && (hasLoader || hasOrigin || hasSo);
    }

    private static void checkXposedIndicators(ZipFile zipFile, DetectionResult result) {
        // Check for common Xposed-related files
        String[] xposedIndicators = {
            "assets/xposed_init",
            "classes.dex", // Might contain Xposed hook classes
        };

        // Also check runtime indicators
        // These can't be detected from APK, need runtime checks

        // For APK-based detection, we mainly rely on LSPatch/Npatch signatures
    }

    /**
     * Runtime Xposed detection methods
     */
    public static boolean isXposedInstalled(Context context) {
        try {
            // Check for Xposed Installer
            context.getPackageManager().getPackageInfo("de.robv.android.xposed.installer", 0);
            return true;
        } catch (Exception ignored) {}

        try {
            // Check for LSPosed Manager
            context.getPackageManager().getPackageInfo("org.lsposed.manager", 0);
            return true;
        } catch (Exception ignored) {}

        try {
            // Check for Npatch Manager
            context.getPackageManager().getPackageInfo("org.lsposed.npatch", 0);
            return true;
        } catch (Exception ignored) {}

        return false;
    }

    /**
     * Check if app is running under Xposed framework
     */
    public static boolean isRunningUnderXposed() {
        try {
            // Check for XposedBridge
            Class.forName("de.robv.android.xposed.XposedBridge");
            return true;
        } catch (ClassNotFoundException ignored) {}

        // Check for suspicious stack traces
        StackTraceElement[] stackTrace = Thread.currentThread().getStackTrace();
        for (StackTraceElement element : stackTrace) {
            String className = element.getClassName();
            if (className.contains("xposed") || className.contains("Xposed") ||
                className.contains("lsposed") || className.contains("LSPosed") ||
                className.contains("edxp") || className.contains("EdXp")) {
                return true;
            }
        }

        // Check for native hook libraries
        try {
            String maps = readMaps();
            if (maps != null && (maps.contains("libxposed") ||
                maps.contains("liblspd") || maps.contains("libnpatch"))) {
                return true;
            }
        } catch (Exception ignored) {}

        return false;
    }

    private static String readMaps() {
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"cat", "/proc/self/maps"});
            process.waitFor();
            java.io.InputStream is = process.getInputStream();
            java.util.Scanner s = new java.util.Scanner(is).useDelimiter("\\A");
            return s.hasNext() ? s.next() : "";
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Compare signatures to detect tampering
     */
    public static boolean compareSignatures(String sig1, String sig2) {
        if (sig1 == null || sig2 == null) return false;

        // Normalize signatures (remove colons and convert to uppercase)
        String normalized1 = sig1.replaceAll("[:\\s]", "").toUpperCase();
        String normalized2 = sig2.replaceAll("[:\\s]", "").toUpperCase();

        return normalized1.equals(normalized2);
    }

    /**
     * Get real APK path, bypassing potential Npatch/LSPatch hooks
     */
    private static String getRealApkPath(Context context) {
        // 方法1: 从/proc/self/maps获取真实路径（最可靠）
        String realPath = getRealApkPathFromProcMaps();
        if (realPath != null && !realPath.contains("/cache/npatch/") && !realPath.contains("/cache/lspatch/")) {
            Log.i(TAG, "Got real APK path from /proc/self/maps: " + realPath);
            return realPath;
        }

        // 方法2: 使用pm path命令
        String codePath = context.getPackageCodePath();
        Log.d(TAG, "getPackageCodePath returned: " + codePath);

        if (codePath != null && (codePath.contains("/cache/npatch/") ||
            codePath.contains("/cache/lspatch/") ||
            codePath.contains("origin.apk"))) {
            Log.d(TAG, "Detected fake APK path from patch framework, getting real path...");

            try {
                Process process = Runtime.getRuntime().exec("pm path " + context.getPackageName());
                java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.InputStreamReader(process.getInputStream()));
                String line = reader.readLine();
                reader.close();
                if (line != null && line.startsWith("package:")) {
                    String path = line.substring(8);
                    Log.d(TAG, "pm path returned real APK: " + path);
                    return path;
                }
            } catch (Exception e) {
                Log.e(TAG, "Failed to get real path via pm command", e);
            }

            try {
                android.content.pm.ApplicationInfo appInfo = context.getApplicationInfo();
                if (appInfo.sourceDir != null && !appInfo.sourceDir.contains("origin.apk")) {
                    return appInfo.sourceDir;
                }
            } catch (Exception e) {
                Log.e(TAG, "Failed to get ApplicationInfo", e);
            }
        }

        return codePath;
    }

    /**
     * 从/proc/self/maps获取真实APK路径
     */
    private static String getRealApkPathFromProcMaps() {
        try {
            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.FileReader("/proc/self/maps"));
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

            // 优先返回非npatch/lspatch缓存的路径
            for (String path : foundPaths) {
                if (!path.contains("/cache/npatch/") &&
                    !path.contains("/cache/lspatch/") &&
                    new File(path).exists()) {
                    return path;
                }
            }

            if (!foundPaths.isEmpty()) {
                return foundPaths.get(0);
            }

        } catch (Exception e) {
            Log.e(TAG, "Failed to read /proc/self/maps", e);
        }
        return null;
    }
}