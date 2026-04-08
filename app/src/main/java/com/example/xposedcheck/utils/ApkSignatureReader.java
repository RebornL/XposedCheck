package com.example.xposedcheck.utils;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.RandomAccessFile;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * 签名验证辅助类 - 直接从APK文件读取签名，绕过PM Hook
 */
public class ApkSignatureReader {
    private static final String TAG = "ApkSignatureReader";

    // APK Signing Block Magic: "APK Sig Block 42"
    private static final byte[] APK_SIG_BLOCK_MAGIC = {
            0x41, 0x50, 0x4b, 0x20, 0x53, 0x69, 0x67, 0x20,
            0x42, 0x6c, 0x6f, 0x63, 0x6b, 0x20, 0x34, 0x32
    };

    // V2签名块ID
    private static final int APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871a;
    // V3签名块ID
    private static final int APK_SIGNATURE_SCHEME_V3_BLOCK_ID = 0xf05368c0;

    public static class SignatureInfo {
        public String sha256;
        public String sha1;
        public String md5;
        public String subject;
        public String issuer;
        public String serialNumber;
        public String validFrom;
        public String validTo;
        public String publicKeyAlgorithm;
        public String signatureAlgorithm;
        public String rawCertificate;

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("SHA-256: ").append(sha256).append("\n");
            sb.append("SHA-1: ").append(sha1).append("\n");
            sb.append("MD5: ").append(md5).append("\n");
            sb.append("Subject: ").append(subject).append("\n");
            sb.append("Issuer: ").append(issuer).append("\n");
            sb.append("Serial: ").append(serialNumber).append("\n");
            sb.append("Valid From: ").append(validFrom).append("\n");
            sb.append("Valid To: ").append(validTo).append("\n");
            sb.append("Public Key Algorithm: ").append(publicKeyAlgorithm).append("\n");
            sb.append("Signature Algorithm: ").append(signatureAlgorithm);
            return sb.toString();
        }
    }

    /**
     * Get signature from PackageManager (may be hooked)
     */
    public static SignatureInfo getSignatureFromPackageManager(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            PackageInfo packageInfo = pm.getPackageInfo(
                context.getPackageName(),
                PackageManager.GET_SIGNATURES
            );

            if (packageInfo.signatures != null && packageInfo.signatures.length > 0) {
                return parseSignature(packageInfo.signatures[0].toByteArray());
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to get signature from PackageManager", e);
        }

        // Try GET_SIGNING_CERTIFICATES for Android P+
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                PackageManager pm = context.getPackageManager();
                PackageInfo packageInfo = pm.getPackageInfo(
                    context.getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES
                );
                if (packageInfo.signingInfo != null) {
                    Signature[] signatures = packageInfo.signingInfo.getApkContentsSigners();
                    if (signatures != null && signatures.length > 0) {
                        return parseSignature(signatures[0].toByteArray());
                    }
                }
            } catch (Exception e) {
                Log.e(TAG, "Failed to get signature from PackageManager (API 28+)", e);
            }
        }

        return null;
    }

    /**
     * 直接从APK文件获取签名（绕过PM Hook）
     */
    public static java.util.List<SignatureInfo> getSelfSignatureFromApk(Context context) {
        java.util.List<SignatureInfo> result = new java.util.ArrayList<>();

        String apkPath = getRealApkPath(context);
        Log.d(TAG, "Reading APK from: " + apkPath);

        if (apkPath == null) {
            Log.e(TAG, "Unable to get APK path");
            return result;
        }

        // 获取V2签名（优先，这是真实签名）
        String v2Hash = getV2V3SignatureFromApk(apkPath);
        if (v2Hash != null) {
            SignatureInfo info = new SignatureInfo();
            info.sha256 = v2Hash;
            info.subject = "From APK Signing Block (V2/V3)";
            result.add(info);
            Log.i(TAG, "V2/V3 signature found: " + v2Hash);
        }

        // 获取V1签名（META-INF）
        String v1Hash = getV1SignatureFromApk(apkPath);
        if (v1Hash != null && result.isEmpty()) {
            SignatureInfo info = new SignatureInfo();
            info.sha256 = v1Hash;
            info.subject = "From META-INF (V1)";
            result.add(info);
            Log.i(TAG, "V1 signature found: " + v1Hash);
        }

        if (result.isEmpty()) {
            Log.e(TAG, "Unable to read APK signature directly");
        }

        return result;
    }

    /**
     * 获取真实APK路径，绕过NPatch/LSPatch Hook
     */
    private static String getRealApkPath(Context context) {
        // 方法1: 从/proc/self/maps获取真实路径
        String realPath = getRealApkPathFromProcMaps();
        if (realPath != null && !realPath.contains("/cache/npatch/") && !realPath.contains("/cache/lspatch/")) {
            Log.i(TAG, "Got real APK path from /proc/self/maps: " + realPath);
            return realPath;
        }

        // 方法2: 使用pm path命令
        try {
            Process process = Runtime.getRuntime().exec("pm path " + context.getPackageName());
            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();
            if (line != null && line.startsWith("package:")) {
                String path = line.substring(8);
                Log.i(TAG, "Got APK path from pm command: " + path);
                return path;
            }
        } catch (Exception e) {
            Log.e(TAG, "pm path command failed", e);
        }

        // 方法3: 使用sourceDir
        try {
            String sourceDir = context.getApplicationInfo().sourceDir;
            if (sourceDir != null && !sourceDir.contains("origin.apk")) {
                return sourceDir;
            }
        } catch (Exception e) {
            Log.e(TAG, "getApplicationInfo failed", e);
        }

        // 方法4: 使用getPackageCodePath
        return context.getPackageCodePath();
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

            // 如果只有缓存路径
            if (!foundPaths.isEmpty()) {
                return foundPaths.get(0);
            }

        } catch (Exception e) {
            Log.e(TAG, "Failed to read /proc/self/maps", e);
        }
        return null;
    }

    /**
     * 从APK的META-INF目录获取V1签名
     */
    private static String getV1SignatureFromApk(String apkPath) {
        try {
            java.util.zip.ZipFile zipFile = new java.util.zip.ZipFile(apkPath);
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = zipFile.entries();

            byte[] signatureBlockData = null;

            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry entry = entries.nextElement();
                String name = entry.getName();

                if (name.startsWith("META-INF/") &&
                    (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC"))) {
                    Log.d(TAG, "Found V1 signature block: " + name);

                    java.io.InputStream is = zipFile.getInputStream(entry);
                    signatureBlockData = new byte[(int) entry.getSize()];
                    is.read(signatureBlockData);
                    is.close();
                    break;
                }
            }
            zipFile.close();

            if (signatureBlockData == null) {
                Log.d(TAG, "No V1 signature block found");
                return null;
            }

            // 提取证书
            byte[] certificate = extractCertificateFromPkcs7(signatureBlockData);
            if (certificate == null) {
                return null;
            }

            return computeSha256Hash(certificate);

        } catch (Exception e) {
            Log.e(TAG, "Error parsing V1 signature", e);
            return null;
        }
    }

    /**
     * 从PKCS#7签名块中提取证书
     */
    private static byte[] extractCertificateFromPkcs7(byte[] pkcs7Data) {
        try {
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");

            // 方法1: 使用CertPath解析
            try {
                java.security.cert.CertPath certPath = certFactory.generateCertPath(
                    new ByteArrayInputStream(pkcs7Data), "PKCS7");
                java.util.List<? extends java.security.cert.Certificate> certs = certPath.getCertificates();
                if (!certs.isEmpty()) {
                    X509Certificate cert = (X509Certificate) certs.get(0);
                    return cert.getEncoded();
                }
            } catch (Exception ignored) {}

            // 方法2: 搜索证书模式 (30 82 xx xx)
            for (int i = 0; i < pkcs7Data.length - 10; i++) {
                if (pkcs7Data[i] == 0x30 && pkcs7Data[i + 1] == 0x82) {
                    int contentLen = ((pkcs7Data[i + 2] & 0xff) << 8) | (pkcs7Data[i + 3] & 0xff);
                    int totalLen = contentLen + 4;

                    if (totalLen >= 500 && totalLen <= 3000 && i + totalLen <= pkcs7Data.length) {
                        byte[] potentialCert = new byte[totalLen];
                        System.arraycopy(pkcs7Data, i, potentialCert, 0, totalLen);

                        try {
                            X509Certificate testCert = (X509Certificate) certFactory.generateCertificate(
                                new ByteArrayInputStream(potentialCert));
                            return potentialCert;
                        } catch (Exception ignored) {}
                    }
                }
            }

        } catch (Exception e) {
            Log.e(TAG, "Error extracting certificate from PKCS#7", e);
        }
        return null;
    }

    /**
     * 获取V2/V3签名（从APK Signing Block）
     */
    private static String getV2V3SignatureFromApk(String apkPath) {
        RandomAccessFile raf = null;
        try {
            raf = new RandomAccessFile(apkPath, "r");

            // Step 1: 查找EOCD
            long eocdOffset = findEocd(raf);
            if (eocdOffset < 0) {
                Log.e(TAG, "Failed to find EOCD");
                return null;
            }

            // Step 2: 获取Central Directory偏移
            raf.seek(eocdOffset + 16);
            long cdOffset = readUInt32(raf);
            Log.d(TAG, "CD offset: " + cdOffset);

            // Step 3: 检查APK Signing Block
            if (cdOffset < 32) {
                Log.e(TAG, "No APK Signing Block");
                return null;
            }

            // Step 4: 验证Magic
            raf.seek(cdOffset - 16);
            byte[] magic = new byte[16];
            raf.readFully(magic);

            if (!Arrays.equals(magic, APK_SIG_BLOCK_MAGIC)) {
                Log.e(TAG, "APK Signing Block magic mismatch");
                return null;
            }
            Log.d(TAG, "Found APK Signing Block");

            // Step 5: 读取Block Size
            raf.seek(cdOffset - 24);
            long blockSize = readUInt64(raf);

            if (blockSize == 0 || blockSize > cdOffset) {
                Log.e(TAG, "Invalid block size");
                return null;
            }

            // Step 6: 解析签名块
            long blockStart = cdOffset - blockSize - 8;
            raf.seek(blockStart);
            readUInt64(raf); // size1

            byte[] signatureData = null;
            long endOfPairs = cdOffset - 24;

            while (raf.getFilePointer() + 12 <= endOfPairs) {
                long pairSize = readUInt64(raf);
                if (pairSize < 4 || pairSize > Integer.MAX_VALUE) break;

                int pairId = (int) readUInt32(raf);

                if (pairId == APK_SIGNATURE_SCHEME_V2_BLOCK_ID ||
                    pairId == APK_SIGNATURE_SCHEME_V3_BLOCK_ID) {

                    int dataSize = (int) pairSize - 4;
                    signatureData = new byte[dataSize];
                    raf.readFully(signatureData);
                    Log.i(TAG, "Found V2/V3 signature block, size: " + dataSize);
                    break;
                } else {
                    raf.skipBytes((int) pairSize - 4);
                }
            }

            if (signatureData == null) {
                Log.e(TAG, "No V2/V3 signature block found");
                return null;
            }

            // Step 7: 提取证书
            byte[] certificate = extractCertificateFromV2Block(signatureData);
            if (certificate == null) {
                return null;
            }

            return computeSha256Hash(certificate);

        } catch (Exception e) {
            Log.e(TAG, "Error parsing V2/V3 signature", e);
        } finally {
            if (raf != null) {
                try { raf.close(); } catch (Exception ignored) {}
            }
        }
        return null;
    }

    /**
     * 从V2签名块提取证书
     */
    private static byte[] extractCertificateFromV2Block(byte[] block) {
        try {
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
            java.util.List<byte[]> allCerts = new java.util.ArrayList<>();

            int pos = 0;
            int signersSize = readUInt32(block, pos);
            int signersEnd = pos + 4 + signersSize;
            pos += 4;

            while (pos + 4 <= signersEnd && pos < block.length - 4) {
                int signerSize = readUInt32(block, pos);
                if (signerSize <= 0 || pos + 4 + signerSize > block.length) break;

                int signerStart = pos + 4;
                int signedDataSize = readUInt32(block, signerStart);
                int digestsSize = readUInt32(block, signerStart + 4);
                int certsArrayPos = signerStart + 4 + 4 + digestsSize;
                int certsArraySize = readUInt32(block, certsArrayPos);
                certsArrayPos += 4;

                int certsArrayEnd = certsArrayPos + certsArraySize;
                while (certsArrayPos + 4 <= certsArrayEnd && certsArrayPos < block.length - 4) {
                    int certSize = readUInt32(block, certsArrayPos);
                    if (certSize <= 0 || certSize > 3000 || certsArrayPos + 4 + certSize > block.length) break;

                    byte[] certData = new byte[certSize];
                    System.arraycopy(block, certsArrayPos + 4, certData, 0, certSize);

                    try {
                        X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                            new ByteArrayInputStream(certData));
                        allCerts.add(certData);
                        Log.d(TAG, "Found cert: " + cert.getSubjectDN());
                    } catch (Exception ignored) {}

                    certsArrayPos += 4 + certSize;
                }
                pos = signerStart + signerSize;
            }

            // 返回第一个非Debug证书
            for (byte[] certData : allCerts) {
                try {
                    X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                        new ByteArrayInputStream(certData));
                    String subject = cert.getSubjectDN().getName();
                    if (!subject.contains("CN=Android Debug")) {
                        return certData;
                    }
                } catch (Exception ignored) {}
            }

            // 如果没找到，返回第一个
            if (!allCerts.isEmpty()) {
                return allCerts.get(0);
            }

            // 直接搜索证书模式
            return searchCertificatePattern(block);

        } catch (Exception e) {
            Log.e(TAG, "Error extracting certificate from V2 block", e);
            return null;
        }
    }

    /**
     * 直接搜索证书模式
     */
    private static byte[] searchCertificatePattern(byte[] block) {
        try {
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");

            for (int i = 0; i < block.length - 10; i++) {
                if (block[i] == 0x30 && block[i + 1] == 0x82) {
                    int contentLen = ((block[i + 2] & 0xff) << 8) | (block[i + 3] & 0xff);
                    int totalLen = contentLen + 4;

                    if (totalLen >= 400 && totalLen <= 3000 && i + totalLen <= block.length) {
                        byte[] certData = new byte[totalLen];
                        System.arraycopy(block, i, certData, 0, totalLen);

                        try {
                            X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                                new ByteArrayInputStream(certData));
                            String subject = cert.getSubjectDN().getName();
                            if (!subject.contains("CN=Android Debug")) {
                                return certData;
                            }
                        } catch (Exception ignored) {}
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Error in pattern search", e);
        }
        return null;
    }

    /**
     * 查找EOCD
     */
    private static long findEocd(RandomAccessFile raf) throws Exception {
        long fileSize = raf.length();
        long searchStart = fileSize > 65557 ? fileSize - 65557 : 0;

        byte[] buffer = new byte[4];
        for (long i = fileSize - 22; i >= searchStart && i > 0; i--) {
            raf.seek(i);
            raf.readFully(buffer);

            if (buffer[0] == 0x50 && buffer[1] == 0x4b &&
                buffer[2] == 0x05 && buffer[3] == 0x06) {
                return i;
            }
        }
        return -1;
    }

    private static long readUInt32(RandomAccessFile raf) throws Exception {
        byte[] bytes = new byte[4];
        raf.readFully(bytes);
        return readUInt32(bytes, 0);
    }

    private static long readUInt64(RandomAccessFile raf) throws Exception {
        byte[] bytes = new byte[8];
        raf.readFully(bytes);
        return readUInt64(bytes, 0);
    }

    private static long readUInt64(byte[] data, int offset) {
        return (data[offset] & 0xffL) |
               ((data[offset + 1] & 0xffL) << 8) |
               ((data[offset + 2] & 0xffL) << 16) |
               ((data[offset + 3] & 0xffL) << 24) |
               ((data[offset + 4] & 0xffL) << 32) |
               ((data[offset + 5] & 0xffL) << 40) |
               ((data[offset + 6] & 0xffL) << 48) |
               ((data[offset + 7] & 0xffL) << 56);
    }

    private static int readUInt32(byte[] data, int offset) {
        return (data[offset] & 0xff) |
               ((data[offset + 1] & 0xff) << 8) |
               ((data[offset + 2] & 0xff) << 16) |
               ((data[offset + 3] & 0xff) << 24);
    }

    private static String computeSha256Hash(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(data);
        return bytesToHex(hash);
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static SignatureInfo parseSignature(byte[] signatureBytes) {
        try {
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                new ByteArrayInputStream(signatureBytes)
            );

            SignatureInfo info = new SignatureInfo();
            byte[] encoded = cert.getEncoded();
            info.sha256 = bytesToHex(MessageDigest.getInstance("SHA-256").digest(encoded));
            info.sha1 = bytesToHex(MessageDigest.getInstance("SHA-1").digest(encoded));
            info.md5 = bytesToHex(MessageDigest.getInstance("MD5").digest(encoded));
            info.subject = cert.getSubjectX500Principal().getName();
            info.issuer = cert.getIssuerX500Principal().getName();
            info.serialNumber = cert.getSerialNumber().toString(16).toUpperCase();
            info.validFrom = cert.getNotBefore().toString();
            info.validTo = cert.getNotAfter().toString();
            info.publicKeyAlgorithm = cert.getPublicKey().getAlgorithm();
            info.signatureAlgorithm = cert.getSigAlgName();
            info.rawCertificate = bytesToHex(encoded);

            return info;
        } catch (Exception e) {
            Log.e(TAG, "Failed to parse signature", e);
            return null;
        }
    }

    /**
     * 从APK文件路径获取签名
     */
    public static java.util.List<SignatureInfo> getSignatureFromApkFile(String apkPath) {
        java.util.List<SignatureInfo> result = new java.util.ArrayList<>();

        String hash = getV2V3SignatureFromApk(apkPath);
        if (hash != null) {
            SignatureInfo info = new SignatureInfo();
            info.sha256 = hash;
            info.subject = "From APK Signing Block";
            result.add(info);
        } else {
            hash = getV1SignatureFromApk(apkPath);
            if (hash != null) {
                SignatureInfo info = new SignatureInfo();
                info.sha256 = hash;
                info.subject = "From META-INF";
                result.add(info);
            }
        }

        return result;
    }
}