package com.example.xposedcheck.detection;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import com.example.xposedcheck.utils.ApkSignatureReader;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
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
        public String originalSignatureSha256;   // Parsed SHA256 from config
        public String originalCertSubject;       // Parsed subject from config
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
        return detectPatching(context, null, 0);
    }

    /**
     * Detect if the app has been patched by LSPatch or Npatch
     * @param context Application context
     * @param precomputedApkPath Pre-computed APK path (can be shared with signature reader to avoid redundant lookups)
     * @param precomputedFileSize Pre-computed file size from shell (pass 0 to compute internally)
     */
    public static DetectionResult detectPatching(Context context, String precomputedApkPath, long precomputedFileSize) {
        DetectionResult result = new DetectionResult();
        result.detectedIndicators = new ArrayList<>();

        try {
            // Get real APK path, bypassing potential hooks
            String apkPath = precomputedApkPath != null ? precomputedApkPath : getRealApkPath(context);
            Log.d(TAG, "Checking APK: " + apkPath);

            // CRITICAL: Get real APK size via shell command (bypasses Java hooks!)
            // LSPatch hooks File.length(), RandomAccessFile.length(), ZipFile etc.
            // But shell 'stat -c %s' uses native syscalls that can't be hooked from Java
            long realFileSize = precomputedFileSize > 0 ? precomputedFileSize : getRealFileSizeFromShell(apkPath);
            Log.i(TAG, "Real APK size from shell stat: " + realFileSize);

            // Get sizes from potentially hooked Java APIs
            File apkFile = new File(apkPath);
            long javaFileSize = apkFile.length();
            Log.i(TAG, "File.length() size: " + javaFileSize);

            // Track whether file hook was detected (LSPatch may silently hook ZipFile without throwing)
            boolean fileHookDetected = false;

            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(apkPath, "r")) {
                long rafSize = raf.length();
                Log.i(TAG, "RandomAccessFile.length() size: " + rafSize);

                // LSPatch sigBypassLevel=2 hooks ALL file APIs to return origin.apk content
                // Real APK size is larger (contains lspatch assets + origin.apk)
                // Hooked APIs return smaller size (just origin.apk content)
                if (realFileSize > 0 && (javaFileSize < realFileSize || rafSize < realFileSize)) {
                    fileHookDetected = true;
                    result.isLSPatched = true;
                    result.detectedIndicators.add("⚠️ LSPatch FILE HOOK DETECTED!");
                    result.detectedIndicators.add("Real size (shell): " + realFileSize + " bytes");
                    result.detectedIndicators.add("Java File.length(): " + javaFileSize + " bytes");
                    result.detectedIndicators.add("RAF.length(): " + rafSize + " bytes");
                    result.detectedIndicators.add("Size difference = LSPatch assets hidden");
                    Log.i(TAG, "LSPatch detected! Shell sees " + realFileSize +
                          " bytes, but Java APIs see " + javaFileSize + "/" + rafSize + " bytes");
                }
            } catch (Exception e) {
                Log.e(TAG, "Error comparing file sizes", e);
            }

            // Try to read patch config via ZipFile (may be silently hooked by LSPatch)
            boolean zipFileFoundAnything = false;
            try (ZipFile zipFile = new ZipFile(apkPath)) {
                checkLSPatch(zipFile, result);
                checkNpatch(zipFile, result);
                zipFileFoundAnything = result.isLSPatched || result.isNPatched;
            } catch (Exception e) {
                Log.e(TAG, "ZipFile method failed", e);
            }

            // If file hook was detected but ZipFile found nothing, supplement with direct read
            // LSPatch silently hooks ZipFile to hide patched assets (no exception thrown)
            if (fileHookDetected && !zipFileFoundAnything) {
                Log.d(TAG, "ZipFile found nothing but file hook detected - using direct read supplement");
                detectPatchingByDirectRead(apkPath, result, realFileSize);
            }

        } catch (Exception e) {
            Log.e(TAG, "Error detecting patching", e);
            result.error = e.getMessage();
        }

        return result;
    }

    /**
     * Direct read APK file to detect patching (bypasses ZipFile hooks)
     * Similar approach to reading APK signature from V2 block
     * @param apkPath Path to the APK file
     * @param result Detection result to populate
     * @param realFileSize The REAL APK size obtained from shell stat (bypasses Java hooks)
     */
    private static void detectPatchingByDirectRead(String apkPath, DetectionResult result, long realFileSize) {
        try {
            // First check for LSPatch config.json
            byte[] lspatchConfig = extractFileFromZip(apkPath, "assets/lspatch/config.json", realFileSize);
            if (lspatchConfig != null) {
                result.isLSPatched = true;
                result.detectedIndicators.add("LSPatch config found (direct read)");
                Log.i(TAG, "LSPatch config found via direct read!");

                String configStr = new String(lspatchConfig, "UTF-8");
                result.lspatchConfig = configStr;

                // Parse original signature
                try {
                    JSONObject json = new JSONObject(configStr);
                    if (json.has("originalSignature")) {
                        result.originalSignatureFromConfig = json.getString("originalSignature");
                        result.detectedIndicators.add("Original signature found in LSPatch config");
                        parseOriginalSignature(result);
                    }
                } catch (Exception e) {
                    Log.e(TAG, "Error parsing LSPatch config", e);
                }
            }

            // Check for LSPatch loader.dex
            byte[] loader = extractFileFromZip(apkPath, "assets/lspatch/loader.dex", realFileSize);
            if (loader != null) {
                result.detectedIndicators.add("LSPatch loader.dex found (direct read)");
                result.isLSPatched = true;
            }

            // Check for LSPatch origin.apk
            byte[] origin = extractFileFromZip(apkPath, "assets/lspatch/origin.apk", realFileSize);
            if (origin != null) {
                result.detectedIndicators.add("LSPatch origin.apk found (direct read)");
                result.isLSPatched = true;
            }

            // Check for Npatch config.json
            byte[] npatchConfig = extractFileFromZip(apkPath, "assets/npatch/config.json", realFileSize);
            if (npatchConfig != null) {
                result.isNPatched = true;
                result.detectedIndicators.add("Npatch config found (direct read)");
                Log.i(TAG, "Npatch config found via direct read!");

                String configStr = new String(npatchConfig, "UTF-8");
                result.npatchConfig = configStr;

                try {
                    JSONObject json = new JSONObject(configStr);
                    if (json.has("originalSignature")) {
                        result.originalSignatureFromConfig = json.getString("originalSignature");
                        result.detectedIndicators.add("Original signature found in Npatch config");
                        parseOriginalSignature(result);
                    }
                } catch (Exception e) {
                    Log.e(TAG, "Error parsing Npatch config", e);
                }
            }

            // Check for Npatch loader.dex
            byte[] npatchLoader = extractFileFromZip(apkPath, "assets/npatch/loader.dex", realFileSize);
            if (npatchLoader != null) {
                result.detectedIndicators.add("Npatch loader.dex found (direct read)");
                result.isNPatched = true;
            }

            Log.i(TAG, "Detection result: LSPatch=" + result.isLSPatched + ", Npatch=" + result.isNPatched);

        } catch (Exception e) {
            Log.e(TAG, "Error in direct read detection", e);
            // Fallback to ZipFile method
            try (ZipFile zipFile = new ZipFile(apkPath)) {
                checkLSPatch(zipFile, result);
                checkNpatch(zipFile, result);
            } catch (Exception ex) {
                Log.e(TAG, "Fallback ZipFile also failed", ex);
            }
        }
    }

    /**
     * Extract a file from ZIP using shell-based raw file reading (bypasses all Java hooks)
     * LSPatch sigBypassLevel=2 hooks RAF, ZipFile, FileInputStream, etc.
     * Shell dd uses kernel syscalls that cannot be hooked from Java.
     * @param apkPath Path to the APK file
     * @param fileName Target file path within the ZIP
     * @param realFileSize The REAL file size from shell stat (bypasses Java hooks)
     */
    private static byte[] extractFileFromZip(String apkPath, String fileName, long realFileSize) {
        try {
            Log.d(TAG, "Extracting " + fileName + " from APK via shell dd, real size: " + realFileSize);

            if (realFileSize <= 0) {
                Log.e(TAG, "Invalid file size for shell extract");
                return null;
            }

            // Find End of Central Directory (EOCD) via shell read
            // EOCD signature: 0x06054b50 (little-endian: 50 4B 05 06)
            long eocdOffset = -1;
            int eocdLocalOffset = -1;

            // Read the tail of the file (max EOCD search range + EOCD minimum size)
            int eocdSearchRange = 65557 + 22;
            long readStart = Math.max(0, realFileSize - eocdSearchRange);
            int readLength = (int)(realFileSize - readStart);

            byte[] tailData = readBytesViaShell(apkPath, readStart, readLength);
            if (tailData == null || tailData.length < 22) {
                Log.e(TAG, "Failed to read APK tail via shell");
                return null;
            }

            // Search for EOCD signature in the tail data
            for (int i = tailData.length - 22; i >= 0; i--) {
                if (tailData[i] == 0x50 && tailData[i+1] == 0x4b &&
                    tailData[i+2] == 0x05 && tailData[i+3] == 0x06) {
                    eocdOffset = readStart + i;
                    eocdLocalOffset = i;
                    Log.d(TAG, "Found EOCD at offset: " + eocdOffset);
                    break;
                }
            }

            if (eocdOffset < 0) {
                Log.e(TAG, "EOCD not found in APK");
                return null;
            }

            // Read Central Directory offset and size from EOCD via separate shell read
            // EOCD format (minimum 22 bytes):
            //   0-3:   signature (0x06054b50)
            //   4-5:   disk number
            //   6-7:   disk with central directory
            //   8-9:   entries on this disk
            //   10-11: total entries
            //   12-15: central directory size
            //   16-19: central directory file offset
            //   20-21: comment length
            // Read 24 bytes to safely read both CD offset and size
            byte[] eocdFull = readBytesViaShell(apkPath, eocdOffset, 24);
            if (eocdFull == null || eocdFull.length < 20) {
                Log.e(TAG, "Failed to read full EOCD, got " + (eocdFull == null ? 0 : eocdFull.length) + " bytes");
                return null;
            }
            long cdSize = eocdFull.length >= 16 ? readUInt32LE(eocdFull, 12) : 0;
            long cdOffset = eocdFull.length >= 20 ? readUInt32LE(eocdFull, 16) : 0;

            Log.d(TAG, "CD offset: " + cdOffset + ", size: " + cdSize + " (got " + eocdFull.length + " EOCD bytes)");

            // Read entire Central Directory via shell
            if (cdSize <= 0 || cdSize > 10000000) {
                Log.e(TAG, "Invalid CD size: " + cdSize);
                return null;
            }

            byte[] cdData = readBytesViaShell(apkPath, cdOffset, (int) cdSize);
            if (cdData == null) {
                Log.e(TAG, "Failed to read Central Directory via shell");
                return null;
            }
            Log.d(TAG, "Read " + cdData.length + " bytes of Central Directory");

            // Parse Central Directory entries from memory
            long pos = 0;
            long cdEnd = cdSize;

            while (pos < cdEnd - 46) {
                // Check Central Directory entry signature (0x02014b50)
                long sig = readUInt32LE(cdData, (int) pos);
                if (sig != 0x02014b50L) {
                    Log.d(TAG, "Invalid CD signature at " + pos + ": " + Long.toHexString(sig));
                    break;
                }

                // Read fields from CD entry
                int nameLen = readUInt16LE(cdData, (int) pos + 28);
                int extraLen = readUInt16LE(cdData, (int) pos + 30);
                int commentLen = readUInt16LE(cdData, (int) pos + 32);
                int compression = readUInt16LE(cdData, (int) pos + 10);
                long compressedSize = readUInt32LE(cdData, (int) pos + 20);
                long uncompressedSize = readUInt32LE(cdData, (int) pos + 24);
                long localHeaderOffset = readUInt32LE(cdData, (int) pos + 42);

                // Read filename from CD entry
                if (pos + 46 + nameLen > cdData.length) {
                    Log.e(TAG, "CD entry name out of bounds");
                    break;
                }
                byte[] nameBytes = new byte[nameLen];
                System.arraycopy(cdData, (int) pos + 46, nameBytes, 0, nameLen);
                String name = new String(nameBytes, "UTF-8");

                // Check if this is our target file
                if (name.equals(fileName)) {
                    Log.i(TAG, "Found target file: " + name + " at local offset: " + localHeaderOffset);

                    // Read local file header via shell
                    byte[] localHeader = readBytesViaShell(apkPath, localHeaderOffset, 30);
                    if (localHeader == null || localHeader.length < 30) {
                        Log.e(TAG, "Failed to read local header");
                        return null;
                    }

                    long localSig = readUInt32LE(localHeader, 0);
                    if (localSig != 0x04034b50L) {
                        Log.e(TAG, "Invalid local header signature: " + Long.toHexString(localSig));
                        return null;
                    }

                    int localCompression = readUInt16LE(localHeader, 8);
                    long localCompressedSize = readUInt32LE(localHeader, 20);
                    int localNameLen = readUInt16LE(localHeader, 26);
                    int localExtraLen = readUInt16LE(localHeader, 28);

                    long dataSize = localCompressedSize > 0 ? localCompressedSize : compressedSize;

                    Log.d(TAG, "File compression: " + localCompression + ", size: " + dataSize);

                    if (dataSize <= 0 || dataSize > 10000000) {
                        Log.e(TAG, "Invalid data size: " + dataSize);
                        return null;
                    }

                    // Read file data via shell
                    long dataOffset = localHeaderOffset + 30 + localNameLen + localExtraLen;
                    byte[] data = readBytesViaShell(apkPath, dataOffset, (int) dataSize);
                    if (data == null) {
                        Log.e(TAG, "Failed to read file data via shell");
                        return null;
                    }

                    // Decompress if needed
                    if (localCompression == 8) { // DEFLATE
                        java.util.zip.Inflater inflater = new java.util.zip.Inflater(true);
                        inflater.setInput(data);
                        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
                        byte[] outBuffer = new byte[4096];
                        while (!inflater.finished()) {
                            int count = inflater.inflate(outBuffer);
                            baos.write(outBuffer, 0, count);
                        }
                        inflater.end();
                        Log.i(TAG, "Decompressed " + fileName + " from " + dataSize + " to " + baos.size() + " bytes");
                        return baos.toByteArray();
                    } else if (localCompression == 0) { // STORED
                        Log.i(TAG, "Read " + fileName + " directly, size: " + dataSize);
                        return data;
                    }
                }

                // Move to next CD entry
                pos += 46 + nameLen + extraLen + commentLen;
            }

        } catch (Exception e) {
            Log.e(TAG, "Error extracting " + fileName, e);
        }
        return null;
    }

    /**
     * Read bytes from a file using shell dd command (bypasses all Java file hooks)
     * LSPatch sigBypassLevel=2 hooks all Java file APIs but cannot hook shell commands
     * Uses base64 pipe to safely transfer binary data
     */
    private static byte[] readBytesViaShell(String filePath, long offset, int count) {
        try {
            if (offset < 0 || count <= 0 || count > 10000000) {
                Log.e(TAG, "Invalid offset/count: offset=" + offset + ", count=" + count);
                return null;
            }

            // Escape single quotes in file path for safety
            String safePath = filePath.replace("'", "'\\''");

            ProcessBuilder pb = new ProcessBuilder(
                "sh", "-c",
                "dd if='" + safePath + "' bs=1 skip=" + offset + " count=" + count + " 2>/dev/null | base64"
            );
            pb.redirectErrorStream(false);
            Process process = pb.start();

            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(process.getInputStream()));
            StringBuilder base64Builder = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                base64Builder.append(line);
            }
            reader.close();
            process.waitFor();

            if (process.exitValue() != 0) {
                Log.e(TAG, "dd command failed");
                return null;
            }

            String base64Data = base64Builder.toString().trim();
            if (base64Data.isEmpty()) {
                Log.e(TAG, "No output from dd command");
                return null;
            }

            byte[] data = android.util.Base64.decode(base64Data, android.util.Base64.DEFAULT);
            Log.d(TAG, "Read " + data.length + " bytes via shell dd from offset " + offset);
            return data;

        } catch (Exception e) {
            Log.e(TAG, "Error reading bytes via shell dd", e);
            return null;
        }
    }

    /**
     * Read 4-byte little-endian unsigned int from byte array
     */
    private static long readUInt32LE(byte[] data, int offset) {
        return (data[offset] & 0xFFL) |
               ((data[offset + 1] & 0xFFL) << 8) |
               ((data[offset + 2] & 0xFFL) << 16) |
               ((data[offset + 3] & 0xFFL) << 24);
    }

    /**
     * Read 2-byte little-endian unsigned short from byte array
     */
    private static int readUInt16LE(byte[] data, int offset) {
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8);
    }

    private static void checkLSPatch(ZipFile zipFile, DetectionResult result) {
        boolean hasConfig = false;
        boolean hasLoader = false;
        boolean hasOrigin = false;
        boolean hasSo = false;

        Log.i(TAG, "=== Checking for LSPatch ===");

        ZipEntry configEntry = zipFile.getEntry(LSPATCH_CONFIG);
        if (configEntry != null) {
            hasConfig = true;
            result.detectedIndicators.add("LSPatch config found: " + LSPATCH_CONFIG);
            Log.i(TAG, "LSPatch config found!");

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
                    // Parse the hex-encoded certificate
                    parseOriginalSignature(result);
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
        Log.i(TAG, "LSPatch detection result: isLSPatched=" + result.isLSPatched +
            " (config=" + hasConfig + ", loader=" + hasLoader + ", origin=" + hasOrigin + ", so=" + hasSo + ")");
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
                    // Parse the hex-encoded certificate
                    parseOriginalSignature(result);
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
     * Get real file size using shell command (bypasses Java hooks)
     * LSPatch hooks File.length(), RandomAccessFile.length() etc.
     * But shell uses native Linux syscalls that can't be hooked from Java
     * Prefer stat, fallback to ls -l
     */
    private static long getRealFileSizeFromShell(String filePath) {
        // Method 1: 'stat -c %s' (preferred)
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"stat", "-c", "%s", filePath});
            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();
            process.waitFor();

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
            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();
            process.waitFor();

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
                Process process = Runtime.getRuntime().exec(new String[]{"pm", "path", context.getPackageName()});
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

    /**
     * Parse originalSignature (hex string) from config into certificate info
     * originalSignature is the DER-encoded certificate in hex format
     */
    private static void parseOriginalSignature(DetectionResult result) {
        if (result.originalSignatureFromConfig == null || result.originalSignatureFromConfig.isEmpty()) {
            return;
        }

        try {
            // Convert hex string to byte array
            String hex = result.originalSignatureFromConfig;
            byte[] certBytes = new byte[hex.length() / 2];
            for (int i = 0; i < certBytes.length; i++) {
                certBytes[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }

            // Parse X509Certificate
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                new ByteArrayInputStream(certBytes));

            // Extract info
            result.originalCertSubject = cert.getSubjectX500Principal().getName();
            result.originalSignatureSha256 = bytesToHex(
                MessageDigest.getInstance("SHA-256").digest(certBytes));

            Log.i(TAG, "Parsed original signature - Subject: " + result.originalCertSubject);
            Log.i(TAG, "Parsed original signature - SHA256: " + result.originalSignatureSha256);

            // Add to indicators
            result.detectedIndicators.add("Original cert subject: " + result.originalCertSubject);

        } catch (Exception e) {
            Log.e(TAG, "Failed to parse original signature", e);
        }
    }

    private static final char[] HEX_ARRAY = "0123456789abcdef".toCharArray();

    private static String bytesToHex(byte[] bytes) {
        char[] hexChars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            hexChars[i * 2] = HEX_ARRAY[v >>> 4];
            hexChars[i * 2 + 1] = HEX_ARRAY[v & 0x0F];
        }
        return new String(hexChars);
    }
}