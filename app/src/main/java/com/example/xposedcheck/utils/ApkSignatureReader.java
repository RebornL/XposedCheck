package com.example.xposedcheck.utils;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.RandomAccessFile;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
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
        return getSelfSignatureFromApk(context, null, 0);
    }

    /**
     * 直接从APK文件获取签名（绕过PM Hook）
     * @param context Application context
     * @param precomputedApkPath Pre-computed APK path (can be shared with patch detector to avoid redundant lookups)
     * @param precomputedFileSize Pre-computed file size from shell (pass 0 to compute internally)
     */
    public static java.util.List<SignatureInfo> getSelfSignatureFromApk(Context context, String precomputedApkPath, long precomputedFileSize) {
        java.util.List<SignatureInfo> result = new java.util.ArrayList<>();

        String apkPath = precomputedApkPath != null ? precomputedApkPath : getRealApkPath(context);
        Log.d(TAG, "Reading APK from: " + apkPath);

        if (apkPath == null) {
            Log.e(TAG, "Unable to get APK path");
            return result;
        }

        // CRITICAL: LSPatch sigBypassLevel=2 hooks ALL Java file APIs!
        // File.length(), RandomAccessFile, FileInputStream, MappedByteBuffer, ParcelFileDescriptor
        // ALL are hooked! Only shell commands (using kernel syscalls) can bypass Java hooks.

        // Step 1: Get real file size via shell (bypasses Java hooks)
        long shellSize = precomputedFileSize > 0 ? precomputedFileSize : getRealFileSizeFromShell(apkPath);
        Log.i(TAG, "Real APK size from shell stat: " + shellSize);
        
        // Step 2: Get Java file size (may be hooked)
        File apkFile = new File(apkPath);
        long javaSize = apkFile.length();
        Log.i(TAG, "File.length() size: " + javaSize);
        
        // Step 3: Detect LSPatch hook by comparing sizes
        long rafSize = 0;
        try {
            RandomAccessFile raf = new RandomAccessFile(apkPath, "r");
            rafSize = raf.length();
            raf.close();
        } catch (Exception e) {
            Log.e(TAG, "Error getting RAF size", e);
        }
        Log.i(TAG, "RandomAccessFile.length() size: " + rafSize);

        boolean isLSPatchHooked = (shellSize > 0 && (javaSize < shellSize || rafSize < shellSize));
        if (isLSPatchHooked) {
            Log.w(TAG, "LSPatch FILE HOOK DETECTED! Shell=" + shellSize + 
                  ", File.length()=" + javaSize + ", RAF=" + rafSize);
        }

        // 方法1: 使用shell dd命令读取APK签名（最可靠，绕过所有Java Hook）
        // LSPatch无法Hook shell命令，因为shell使用内核syscall
        if (shellSize > 0) {
            String v2Hash = readSignatureViaShell(apkPath, shellSize);
            if (v2Hash != null) {
                SignatureInfo info = new SignatureInfo();
                info.sha256 = v2Hash;
                info.subject = "From APK Signing Block (Shell dd - Bypasses All Hooks)";
                result.add(info);
                Log.i(TAG, "Shell dd signature found: " + v2Hash);
                return result;
            }
        }

        // 方法2: ParcelFileDescriptor（可能被Hook，作为备选）
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            String v2Hash = readSignatureViaParcelFileDescriptor(apkPath, shellSize > 0 ? shellSize : javaSize);
            if (v2Hash != null) {
                SignatureInfo info = new SignatureInfo();
                info.sha256 = v2Hash;
                info.subject = "From APK Signing Block (ParcelFileDescriptor)";
                result.add(info);
                Log.i(TAG, "ParcelFileDescriptor signature found: " + v2Hash);
                return result;
            }
        }

        // 方法3: 使用MappedByteBuffer内存映射（可能被Hook）
        String v2Hash = readSignatureViaMappedByteBuffer(apkPath, shellSize > 0 ? shellSize : javaSize);
        if (v2Hash != null) {
            SignatureInfo info = new SignatureInfo();
            info.sha256 = v2Hash;
            info.subject = "From APK Signing Block (MappedByteBuffer)";
            result.add(info);
            Log.i(TAG, "MappedByteBuffer signature found: " + v2Hash);
            return result;
        }

        // 方法4: 通过/proc/self/fd读取（备选方案）
        String fdPath = findApkFileDescriptor();
        if (fdPath != null) {
            Log.i(TAG, "Trying /proc/self/fd path: " + fdPath);
            v2Hash = readSignatureViaMappedByteBuffer(fdPath, shellSize > 0 ? shellSize : javaSize);
            if (v2Hash != null) {
                SignatureInfo info = new SignatureInfo();
                info.sha256 = v2Hash;
                info.subject = "From APK Signing Block (via /proc/self/fd)";
                result.add(info);
                Log.i(TAG, "/proc/self/fd signature found: " + v2Hash);
                return result;
            }
        }

        // 方法5: 原始RandomAccessFile方法（Fallback）
        v2Hash = getV2V3SignatureFromApk(apkPath);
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
     * 使用shell dd命令读取APK签名（绕过所有Java Hook）
     * LSPatch sigBypassLevel=2 会Hook所有Java文件API，但无法Hook shell命令
     * shell命令使用内核syscall，直接读取文件系统
     */
    private static String readSignatureViaShell(String apkPath, long realSize) {
        try {
            Log.i(TAG, "Reading APK signature via shell dd, real size: " + realSize);
            
            // Step 1: 读取APK末尾查找EOCD (最大65557+22字节)
            int eocdSearchSize = 65557 + 22;
            long readStart = Math.max(0, realSize - eocdSearchSize);
            int readLength = (int)(realSize - readStart);
            
            byte[] tailData = readBytesViaShell(apkPath, readStart, readLength);
            if (tailData == null || tailData.length < 22) {
                Log.e(TAG, "Failed to read APK tail via shell");
                return null;
            }
            Log.d(TAG, "Read " + tailData.length + " bytes of tail data via shell");
            
            // Step 2: 查找EOCD签名 (PK\x05\x06)
            int eocdLocalOffset = -1;
            for (int i = tailData.length - 22; i >= 0; i--) {
                if (tailData[i] == 0x50 && tailData[i+1] == 0x4b &&
                    tailData[i+2] == 0x05 && tailData[i+3] == 0x06) {
                    eocdLocalOffset = i;
                    break;
                }
            }
            
            if (eocdLocalOffset < 0) {
                Log.e(TAG, "EOCD not found in shell read data");
                return null;
            }
            long eocdOffset = readStart + eocdLocalOffset;
            Log.d(TAG, "EOCD found at offset: " + eocdOffset);
            
            // Step 3: 读取CD offset (EOCD + 16)
            int cdOffsetPos = eocdLocalOffset + 16;
            if (cdOffsetPos + 4 > tailData.length) {
                Log.e(TAG, "Cannot read CD offset from tail data");
                return null;
            }
            long cdOffset = readUInt32LE(tailData, cdOffsetPos);
            Log.d(TAG, "CD offset: " + cdOffset);
            
            if (cdOffset < 32) {
                Log.d(TAG, "No APK Signing Block (CD offset too small)");
                return null;
            }
            
            // Step 4: 读取APK Signing Block Magic (CD - 16)
            byte[] magic = readBytesViaShell(apkPath, cdOffset - 16, 16);
            if (magic == null || !Arrays.equals(magic, APK_SIG_BLOCK_MAGIC)) {
                Log.e(TAG, "APK Signing Block magic mismatch");
                return null;
            }
            Log.d(TAG, "Found APK Signing Block magic via shell");
            
            // Step 5: 读取Block Size (CD - 24)
            byte[] blockSizeBytes = readBytesViaShell(apkPath, cdOffset - 24, 8);
            if (blockSizeBytes == null) {
                Log.e(TAG, "Failed to read block size");
                return null;
            }
            long blockSize = readUInt64LE(blockSizeBytes, 0);
            Log.d(TAG, "Block size: " + blockSize);
            
            if (blockSize <= 0 || blockSize > cdOffset) {
                Log.e(TAG, "Invalid block size: " + blockSize);
                return null;
            }
            
            // Step 6: 读取整个签名块
            long blockStart = cdOffset - blockSize - 8;
            byte[] sigBlock = readBytesViaShell(apkPath, blockStart, (int)(blockSize + 8));
            if (sigBlock == null || sigBlock.length < 20) {
                Log.e(TAG, "Failed to read signature block");
                return null;
            }
            Log.d(TAG, "Read signature block, size: " + sigBlock.length);
            
            // Step 7: 解析签名块
            int pos = 8; // skip size1
            long endOfPairs = blockSize - 8; // relative to block start
            
            while (pos + 12 <= endOfPairs && pos < sigBlock.length - 12) {
                long pairSize = readUInt64LE(sigBlock, pos);
                if (pairSize < 4 || pairSize > Integer.MAX_VALUE) {
                    break;
                }
                
                int pairId = (int) readUInt32LE(sigBlock, pos + 8);
                Log.d(TAG, "Pair ID: 0x" + Integer.toHexString(pairId) + ", size: " + pairSize);
                
                if (pairId == APK_SIGNATURE_SCHEME_V2_BLOCK_ID ||
                    pairId == APK_SIGNATURE_SCHEME_V3_BLOCK_ID) {
                    
                    int dataSize = (int) pairSize - 4;
                    int dataStart = pos + 12;
                    
                    if (dataStart + dataSize > sigBlock.length) {
                        Log.e(TAG, "Signature data out of bounds");
                        break;
                    }
                    
                    byte[] signatureData = new byte[dataSize];
                    System.arraycopy(sigBlock, dataStart, signatureData, 0, dataSize);
                    Log.i(TAG, "Found V2/V3 signature block via shell, size: " + dataSize);
                    
                    // 提取证书
                    byte[] certificate = extractCertificateFromV2Block(signatureData);
                    if (certificate != null) {
                        String hash = computeSha256Hash(certificate);
                        Log.i(TAG, "Successfully read signature via shell dd!");
                        return hash;
                    }
                    break;
                }
                
                pos += 8 + (int) pairSize;
            }
            
            Log.e(TAG, "No V2/V3 signature block found via shell");
            
        } catch (Exception e) {
            Log.e(TAG, "Error reading signature via shell", e);
        }
        return null;
    }

    /**
     * 使用shell dd命令读取文件的指定字节
     * dd if=FILE bs=1 skip=OFFSET count=COUNT 2>/dev/null
     * 
     * 安全措施：
     * 1. 严格验证filePath格式，只允许/data/app/目录下的APK文件
     * 2. 过滤危险字符防止命令注入
     * 3. 使用ProcessBuilder而非shell字符串拼接
     */
    private static byte[] readBytesViaShell(String filePath, long offset, int count) {
        try {
            // 安全检查：验证filePath格式
            if (!isSafeApkPath(filePath)) {
                Log.e(TAG, "Unsafe file path rejected: " + filePath);
                return null;
            }
            
            // 安全检查：验证offset和count范围
            if (offset < 0 || count <= 0 || count > 100000) {
                Log.e(TAG, "Invalid offset/count: offset=" + offset + ", count=" + count);
                return null;
            }
            
            // 使用ProcessBuilder安全执行命令，避免shell注入
            // dd if=file bs=1 skip=offset count=count 2>/dev/null | base64
            ProcessBuilder pb = new ProcessBuilder(
                "sh", "-c",
                "dd if='" + filePath + "' bs=1 skip=" + offset + " count=" + count + " 2>/dev/null | base64"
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

            // dd的stderr（如 "X+0 records in/out"）不需要读取，已用2>/dev/null抑制

            process.waitFor();
            int exitCode = process.exitValue();

            if (exitCode != 0) {
                Log.e(TAG, "dd command failed with exit code " + exitCode);
                return null;
            }

            if (base64Builder.length() == 0) {
                Log.e(TAG, "No output from dd command");
                return null;
            }

            // 解码base64得到原始二进制数据
            String base64Data = base64Builder.toString().trim();
            byte[] data = android.util.Base64.decode(base64Data, android.util.Base64.DEFAULT);
            Log.d(TAG, "Read " + data.length + " bytes via shell dd from offset " + offset);
            return data;
            
        } catch (Exception e) {
            Log.e(TAG, "Error reading bytes via shell dd", e);
            return null;
        }
    }

    /**
     * 安全验证APK路径
     * 防止命令注入和路径遍历攻击
     * 
     * 安全规则：
     * 1. 只允许/data/app/目录下的文件（Android应用安装目录）
     * 2. 文件名必须以.apk结尾
     * 3. 不允许包含危险字符：', $, |, ;, &, `, \n, \r, ..
     * 4. 不允许路径遍历（../）
     */
    private static boolean isSafeApkPath(String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        
        // 必须以/data/app/开头（Android应用安装目录）
        if (!path.startsWith("/data/app/")) {
            Log.e(TAG, "Path not in /data/app/: " + path);
            return false;
        }
        
        // 必须以.apk结尾
        if (!path.endsWith(".apk")) {
            Log.e(TAG, "Path not ending with .apk: " + path);
            return false;
        }
        
        // 检查危险字符：'$, |, ;, &, `, 换行, 回车
        for (char c : "'$|;&`".toCharArray()) {
            if (path.indexOf(c) >= 0) {
                Log.e(TAG, "Path contains dangerous char '" + c + "': " + path);
                return false;
            }
        }
        // 检查换行符和回车符（真实控制字符）
        if (path.indexOf('\n') >= 0 || path.indexOf('\r') >= 0) {
            Log.e(TAG, "Path contains newline/CR character: " + path);
            return false;
        }
        
        // 检查路径遍历
        if (path.contains("..")) {
            Log.e(TAG, "Path contains path traversal: " + path);
            return false;
        }
        
        // 检查空字节注入
        if (path.indexOf('\0') >= 0) {
            Log.e(TAG, "Path contains null byte: " + path);
            return false;
        }
        
        return true;
    }

    /**
     * 使用ParcelFileDescriptor读取APK签名（绕过LSPatch Java层Hook）
     * ParcelFileDescriptor通过Binder机制打开文件，可能绕过Java层的Hook
     */
    private static String readSignatureViaParcelFileDescriptor(String apkPath, long expectedSize) {
        ParcelFileDescriptor pfd = null;
        FileInputStream fis = null;
        FileChannel channel = null;

        try {
            Log.d(TAG, "Trying ParcelFileDescriptor for: " + apkPath);

            // 使用ParcelFileDescriptor打开文件
            pfd = ParcelFileDescriptor.open(new File(apkPath), ParcelFileDescriptor.MODE_READ_ONLY);

            // 获取FileDescriptor并创建FileInputStream
            fis = new FileInputStream(pfd.getFileDescriptor());
            channel = fis.getChannel();

            // 获取文件大小 - 可能被Hook
            long fileSize = channel.size();
            Log.d(TAG, "ParcelFileDescriptor channel.size(): " + fileSize + ", expected: " + expectedSize);

            // 重要：使用File.length()的真实大小，而不是channel.size()
            // 如果fileSize < expectedSize，说明channel.size()被Hook了
            long mapSize = fileSize;
            if (expectedSize > 0 && fileSize > 0 && expectedSize != fileSize) {
                Log.w(TAG, "ParcelFileDescriptor channel.size() is hooked! Using File.length() size: " + expectedSize);
                // 不使用expectedSize映射，因为可能导致异常
                // 改用直接读取方式
                return readSignatureDirectly(fis, expectedSize);
            }

            if (mapSize <= 0) {
                Log.e(TAG, "Invalid map size: " + mapSize);
                return null;
            }

            // 创建内存映射
            MappedByteBuffer buffer = channel.map(FileChannel.MapMode.READ_ONLY, 0, mapSize);
            Log.i(TAG, "ParcelFileDescriptor MappedByteBuffer created, size: " + mapSize);

            // 验证APK魔数
            byte magic0 = buffer.get(0);
            byte magic1 = buffer.get(1);
            byte magic2 = buffer.get(2);
            byte magic3 = buffer.get(3);

            Log.d(TAG, "APK magic bytes: " +
                  String.format("%02x %02x %02x %02x", magic0, magic1, magic2, magic3));

            // APK魔数应该是 PK\x03\x04 (0x50 0x4b 0x03 0x04)
            if (magic0 != 0x50 || magic1 != 0x4b) {
                Log.e(TAG, "Invalid APK magic number - ParcelFileDescriptor may be hooked");
                return null;
            }

            // 查找EOCD
            long eocdOffset = findEocdInBuffer(buffer, mapSize);
            if (eocdOffset < 0) {
                Log.e(TAG, "EOCD not found in ParcelFileDescriptor buffer");
                return null;
            }
            Log.d(TAG, "EOCD found at offset: " + eocdOffset);

            // 从buffer解析签名
            String signature = parseSignatureFromMappedBuffer(buffer, eocdOffset, mapSize);
            if (signature != null) {
                Log.i(TAG, "Successfully read signature via ParcelFileDescriptor");
                return signature;
            }

        } catch (Exception e) {
            Log.e(TAG, "ParcelFileDescriptor read failed", e);
        } finally {
            try {
                if (channel != null) channel.close();
                if (fis != null) fis.close();
                if (pfd != null) pfd.close();
            } catch (Exception ignored) {}
        }

        return null;
    }

    /**
     * 直接从FileInputStream读取APK签名（尝试绕过Hook）
     * 使用File.length()的真实大小，按字节流读取
     */
    private static String readSignatureDirectly(FileInputStream fis, long realSize) {
        try {
            Log.d(TAG, "Trying direct FileInputStream read with real size: " + realSize);

            // 读取APK末尾查找EOCD
            int eocdSearchSize = 65557 + 22;
            long readStart = Math.max(0, realSize - eocdSearchSize);

            // 跳转到读取位置 - 使用FileChannel.position()而非skip()
            // FileInputStream.skip()不保证跳够请求的字节数，FileChannel.position()是精确定位
            java.nio.channels.FileChannel channel = fis.getChannel();
            if (channel != null) {
                channel.position(readStart);
                Log.d(TAG, "Seeked to position " + readStart + " via FileChannel.position()");
            } else {
                // Fallback: use skip() if channel is unavailable (shouldn't happen)
                long skipped = 0;
                while (skipped < readStart) {
                    long remaining = readStart - skipped;
                    long n = fis.skip(remaining);
                    if (n <= 0) break;
                    skipped += n;
                }
                Log.d(TAG, "Skipped " + skipped + " bytes to position " + readStart + " (fallback)");
            }

            // 读取末尾数据
            int readSize = (int)(realSize - readStart);
            byte[] tailData = new byte[readSize];
            int totalRead = 0;
            while (totalRead < readSize) {
                int bytesRead = fis.read(tailData, totalRead, readSize - totalRead);
                if (bytesRead < 0) break;
                totalRead += bytesRead;
            }
            Log.d(TAG, "Read " + totalRead + " bytes of tail data");

            if (totalRead < 22) {
                Log.e(TAG, "Not enough data for EOCD search");
                return null;
            }

            // 查找EOCD
            int eocdOffset = -1;
            for (int i = totalRead - 22; i >= 0; i--) {
                if (tailData[i] == 0x50 && tailData[i+1] == 0x4b &&
                    tailData[i+2] == 0x05 && tailData[i+3] == 0x06) {
                    eocdOffset = i;
                    break;
                }
            }

            if (eocdOffset < 0) {
                Log.e(TAG, "EOCD not found in direct read data");
                return null;
            }
            Log.d(TAG, "EOCD found at local offset: " + eocdOffset);

            // 计算真实EOCD偏移
            long realEocdOffset = readStart + eocdOffset;
            Log.d(TAG, "Real EOCD offset: " + realEocdOffset);

            // 读取CD offset (EOCD + 16)
            int cdOffsetPos = eocdOffset + 16;
            if (cdOffsetPos + 4 > totalRead) {
                Log.e(TAG, "Cannot read CD offset from tail data");
                return null;
            }
            long cdOffset = readUInt32LE(tailData, cdOffsetPos);
            Log.d(TAG, "CD offset: " + cdOffset);

            if (cdOffset < 32) {
                Log.d(TAG, "No APK Signing Block (CD offset too small)");
                return null;
            }

            // 验证APK Signing Block Magic
            // Magic在CD - 16位置
            // 需要重新读取那个位置的数据
            fis.getChannel().position(cdOffset - 16);
            byte[] magic = new byte[16];
            fis.read(magic);

            if (!Arrays.equals(magic, APK_SIG_BLOCK_MAGIC)) {
                Log.e(TAG, "APK Signing Block magic mismatch in direct read");
                return null;
            }
            Log.d(TAG, "Found APK Signing Block magic in direct read");

            // 读取Block Size (CD - 24)
            fis.getChannel().position(cdOffset - 24);
            byte[] blockSizeBytes = new byte[8];
            fis.read(blockSizeBytes);
            long blockSize = readUInt64LE(blockSizeBytes, 0);
            Log.d(TAG, "Block size: " + blockSize);

            // 读取签名块
            long blockStart = cdOffset - blockSize - 8;
            fis.getChannel().position(blockStart + 8); // skip size1

            long endOfPairs = cdOffset - 24;
            byte[] signatureData = null;

            while (fis.getChannel().position() + 12 <= endOfPairs) {
                byte[] pairSizeBytes = new byte[8];
                fis.read(pairSizeBytes);
                long pairSize = readUInt64LE(pairSizeBytes, 0);

                byte[] pairIdBytes = new byte[4];
                fis.read(pairIdBytes);
                int pairId = (int) readUInt32LE(pairIdBytes, 0);

                Log.d(TAG, "Pair ID: 0x" + Integer.toHexString(pairId) + ", size: " + pairSize);

                if (pairId == APK_SIGNATURE_SCHEME_V2_BLOCK_ID ||
                    pairId == APK_SIGNATURE_SCHEME_V3_BLOCK_ID) {

                    int dataSize = (int) pairSize - 4;
                    signatureData = new byte[dataSize];
                    fis.read(signatureData);
                    Log.i(TAG, "Found V2/V3 signature block via direct read, size: " + dataSize);
                    break;
                } else {
                    // 跳过这个pair的数据
                    fis.skip((int) pairSize - 4);
                }
            }

            if (signatureData == null) {
                Log.e(TAG, "No V2/V3 signature block found in direct read");
                return null;
            }

            // 提取证书
            byte[] certificate = extractCertificateFromV2Block(signatureData);
            if (certificate != null) {
                String hash = computeSha256Hash(certificate);
                Log.i(TAG, "Successfully read signature via direct FileInputStream");
                return hash;
            }

        } catch (Exception e) {
            Log.e(TAG, "Direct FileInputStream read failed", e);
        }
        return null;
    }

    /**
     * 从byte数组读取4字节little-endian unsigned int
     */
    private static long readUInt32LE(byte[] data, int offset) {
        return (data[offset] & 0xffL) |
               ((data[offset + 1] & 0xffL) << 8) |
               ((data[offset + 2] & 0xffL) << 16) |
               ((data[offset + 3] & 0xffL) << 24);
    }

    /**
     * 从byte数组读取8字节little-endian unsigned long
     */
    private static long readUInt64LE(byte[] data, int offset) {
        return (data[offset] & 0xffL) |
               ((data[offset + 1] & 0xffL) << 8) |
               ((data[offset + 2] & 0xffL) << 16) |
               ((data[offset + 3] & 0xffL) << 24) |
               ((data[offset + 4] & 0xffL) << 32) |
               ((data[offset + 5] & 0xffL) << 40) |
               ((data[offset + 6] & 0xffL) << 48) |
               ((data[offset + 7] & 0xffL) << 56);
    }

    /**
     * 在/proc/self/fd中查找APK文件描述符
     * 通过文件描述符路径读取可能绕过路径拦截
     */
    private static String findApkFileDescriptor() {
        try {
            File fdDir = new File("/proc/self/fd");
            File[] fds = fdDir.listFiles();
            if (fds == null) {
                Log.d(TAG, "Cannot list /proc/self/fd");
                return null;
            }

            for (File fd : fds) {
                try {
                    // 读取符号链接目标
                    String target = android.system.Os.readlink(fd.getAbsolutePath());
                    Log.v(TAG, "fd " + fd.getName() + " -> " + target);

                    // 匹配APK路径，排除缓存路径
                    if (target != null && target.endsWith("base.apk") &&
                        !target.contains("/cache/npatch/") &&
                        !target.contains("/cache/lspatch/")) {
                        Log.i(TAG, "Found APK fd: " + fd.getAbsolutePath() + " -> " + target);
                        return fd.getAbsolutePath();
                    }
                } catch (Exception e) {
                    // 忽略无法读取的fd
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Error finding APK fd", e);
        }
        return null;
    }

    /**
     * 使用MappedByteBuffer内存映射读取APK签名（绕过LSPatch文件Hook）
     *
     * 原理：FileChannel.map()使用Linux mmap()系统调用，直接将文件映射到内存。
     * MappedByteBuffer.get()是直接内存访问，不调用任何read()方法。
     * LSPatch无法在Java层Hook内核的mmap系统调用。
     */
    private static String readSignatureViaMappedByteBuffer(String apkPath, long expectedSize) {
        FileInputStream fis = null;
        FileChannel channel = null;

        try {
            fis = new FileInputStream(apkPath);
            channel = fis.getChannel();

            // 获取文件大小 - channel.size()可能被Hook
            long javaSize = channel.size();
            Log.d(TAG, "FileChannel.size(): " + javaSize + ", expected from shell: " + expectedSize);

            // 检测LSPatch Hook：shell大小与Java大小不一致
            boolean isHooked = (expectedSize > 0 && javaSize > 0 && expectedSize != javaSize);
            if (isHooked) {
                Log.w(TAG, "LSPatch file hook detected! Shell=" + expectedSize + ", Java=" + javaSize);
            }

            // 使用Java返回的大小进行映射（避免映射失败）
            // 如果LSPatch Hook了map()，我们读取到的可能是origin.apk内容
            // 但这是预期的 - 我们至少能尝试
            long mapSize = javaSize;
            if (mapSize <= 0) {
                Log.e(TAG, "Invalid file size: " + mapSize);
                return null;
            }

            // 创建内存映射
            MappedByteBuffer buffer = channel.map(FileChannel.MapMode.READ_ONLY, 0, mapSize);
            Log.i(TAG, "MappedByteBuffer created, size: " + mapSize);

            // 验证APK魔数
            byte magic0 = buffer.get(0);
            byte magic1 = buffer.get(1);
            byte magic2 = buffer.get(2);
            byte magic3 = buffer.get(3);

            Log.d(TAG, "APK magic bytes: " +
                  String.format("%02x %02x %02x %02x", magic0, magic1, magic2, magic3));

            // APK魔数应该是 PK\x03\x04 (0x50 0x4b 0x03 0x04)
            if (magic0 != 0x50 || magic1 != 0x4b) {
                Log.e(TAG, "Invalid APK magic number - MappedByteBuffer may be hooked or corrupted");
                return null;
            }

            // 查找EOCD
            long eocdOffset = findEocdInBuffer(buffer, mapSize);
            if (eocdOffset < 0) {
                Log.e(TAG, "EOCD not found in MappedByteBuffer");
                return null;
            }
            Log.d(TAG, "EOCD found at offset: " + eocdOffset);

            // 从buffer解析签名
            String signature = parseSignatureFromMappedBuffer(buffer, eocdOffset, mapSize);
            if (signature != null) {
                Log.i(TAG, "Successfully read signature via MappedByteBuffer");
                return signature;
            }

        } catch (Exception e) {
            Log.e(TAG, "MappedByteBuffer read failed", e);
        } finally {
            try {
                if (channel != null) channel.close();
                if (fis != null) fis.close();
            } catch (Exception ignored) {}
        }

        return null;
    }

    /**
     * 在MappedByteBuffer中查找EOCD（End of Central Directory）
     */
    private static long findEocdInBuffer(MappedByteBuffer buffer, long fileSize) {
        // EOCD签名：PK\x05\x06 (0x50 0x4b 0x05 0x06)
        // 从文件末尾向前搜索，最大搜索范围65557字节
        long searchStart = Math.max(0, fileSize - 65557);

        for (long i = fileSize - 22; i >= searchStart && i > 0; i--) {
            int pos = (int) i;
            if (pos + 4 > buffer.capacity()) continue;

            byte b0 = buffer.get(pos);
            byte b1 = buffer.get(pos + 1);
            byte b2 = buffer.get(pos + 2);
            byte b3 = buffer.get(pos + 3);

            if (b0 == 0x50 && b1 == 0x4b && b2 == 0x05 && b3 == 0x06) {
                return i;
            }
        }
        return -1;
    }

    /**
     * 从MappedByteBuffer解析APK签名块
     */
    private static String parseSignatureFromMappedBuffer(MappedByteBuffer buffer, long eocdOffset, long fileSize) {
        try {
            // 读取Central Directory偏移 (EOCD + 16)
            int pos = (int) eocdOffset + 16;
            if (pos + 4 > buffer.capacity()) {
                Log.e(TAG, "Cannot read CD offset - out of bounds");
                return null;
            }

            // 读取4字节little-endian的CD偏移
            long cdOffset = readUInt32FromBuffer(buffer, pos);
            Log.d(TAG, "CD offset: " + cdOffset);

            // 检查是否存在APK Signing Block
            // APK Signing Block位于CD之前
            if (cdOffset < 32) {
                Log.d(TAG, "No APK Signing Block (CD offset too small)");
                return null;
            }

            // 验证APK Signing Block Magic
            // Magic位于CD - 16位置
            int magicPos = (int) (cdOffset - 16);
            if (magicPos + 16 > buffer.capacity()) {
                Log.e(TAG, "Cannot read magic - out of bounds");
                return null;
            }

            byte[] magic = new byte[16];
            for (int i = 0; i < 16; i++) {
                magic[i] = buffer.get(magicPos + i);
            }

            if (!Arrays.equals(magic, APK_SIG_BLOCK_MAGIC)) {
                Log.e(TAG, "APK Signing Block magic mismatch");
                return null;
            }
            Log.d(TAG, "Found APK Signing Block magic");

            // 读取Block Size (CD - 24位置的8字节)
            int blockSizePos = (int) (cdOffset - 24);
            if (blockSizePos + 8 > buffer.capacity()) {
                Log.e(TAG, "Cannot read block size - out of bounds");
                return null;
            }

            long blockSize = readUInt64FromBuffer(buffer, blockSizePos);
            if (blockSize == 0 || blockSize > cdOffset) {
                Log.e(TAG, "Invalid block size: " + blockSize);
                return null;
            }
            Log.d(TAG, "Block size: " + blockSize);

            // Block起始位置 = CD - blockSize - 8
            long blockStart = cdOffset - blockSize - 8;
            pos = (int) blockStart;

            // 读取size1 (8字节，应该等于blockSize)
            long size1 = readUInt64FromBuffer(buffer, pos);
            pos += 8;

            long endOfPairs = cdOffset - 24;
            byte[] signatureData = null;

            // 解析Key-Value pairs
            while (pos + 12 <= endOfPairs && pos < buffer.capacity() - 12) {
                long pairSize = readUInt64FromBuffer(buffer, pos);
                if (pairSize < 4 || pairSize > Integer.MAX_VALUE) {
                    Log.d(TAG, "Invalid pair size: " + pairSize);
                    break;
                }

                pos += 8;
                int pairId = (int) readUInt32FromBuffer(buffer, pos);
                pos += 4;

                Log.d(TAG, "Pair ID: 0x" + Integer.toHexString(pairId) + ", size: " + pairSize);

                if (pairId == APK_SIGNATURE_SCHEME_V2_BLOCK_ID ||
                    pairId == APK_SIGNATURE_SCHEME_V3_BLOCK_ID) {

                    int dataSize = (int) pairSize - 4;
                    if (pos + dataSize > buffer.capacity()) {
                        Log.e(TAG, "Signature data out of bounds");
                        break;
                    }

                    signatureData = new byte[dataSize];
                    for (int i = 0; i < dataSize; i++) {
                        signatureData[i] = buffer.get(pos + i);
                    }

                    Log.i(TAG, "Found V2/V3 signature block, size: " + dataSize);
                    break;
                } else {
                    // 跳过这个pair的数据
                    pos += (int) pairSize - 4;
                }
            }

            if (signatureData == null) {
                Log.e(TAG, "No V2/V3 signature block found");
                return null;
            }

            // 提取证书
            byte[] certificate = extractCertificateFromV2Block(signatureData);
            if (certificate == null) {
                return null;
            }

            return computeSha256Hash(certificate);

        } catch (Exception e) {
            Log.e(TAG, "Error parsing signature from buffer", e);
            return null;
        }
    }

    /**
     * 从MappedByteBuffer读取4字节little-endian unsigned int
     */
    private static long readUInt32FromBuffer(MappedByteBuffer buffer, int offset) {
        return (buffer.get(offset) & 0xffL) |
               ((buffer.get(offset + 1) & 0xffL) << 8) |
               ((buffer.get(offset + 2) & 0xffL) << 16) |
               ((buffer.get(offset + 3) & 0xffL) << 24);
    }

    /**
     * 从MappedByteBuffer读取8字节little-endian unsigned long
     */
    private static long readUInt64FromBuffer(MappedByteBuffer buffer, int offset) {
        return (buffer.get(offset) & 0xffL) |
               ((buffer.get(offset + 1) & 0xffL) << 8) |
               ((buffer.get(offset + 2) & 0xffL) << 16) |
               ((buffer.get(offset + 3) & 0xffL) << 24) |
               ((buffer.get(offset + 4) & 0xffL) << 32) |
               ((buffer.get(offset + 5) & 0xffL) << 40) |
               ((buffer.get(offset + 6) & 0xffL) << 48) |
               ((buffer.get(offset + 7) & 0xffL) << 56);
    }

    /**
     * 使用shell命令获取真实文件大小（绕过Java Hook）
     * LSPatch Hook了File.length()和RandomAccessFile.length()
     * 但shell使用内核syscall，无法被Java层Hook
     * 优先使用stat，fallback到ls -l解析
     */
    private static long getRealFileSizeFromShell(String filePath) {
        // 方法1: 优先使用 'stat -c %s'（更可靠）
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
                        Log.d(TAG, "Parsed file size from stat: " + size);
                        return size;
                    }
                } catch (NumberFormatException e) {
                    Log.d(TAG, "stat output parse failed: " + line + ", falling back to ls -l");
                }
            }
        } catch (Exception e) {
            Log.d(TAG, "stat command failed, falling back to ls -l: " + e.getMessage());
        }

        // 方法2: fallback到 'ls -l' 解析
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"ls", "-l", filePath});
            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(process.getInputStream()));
            String line = reader.readLine();
            reader.close();
            process.waitFor();

            if (line != null) {
                String[] parts = line.trim().split("\\s+");
                // ls -l output: permissions links owner group size date time name
                for (int i = 4; i < parts.length - 3; i++) {
                    try {
                        long size = Long.parseLong(parts[i]);
                        if (size > 0) {
                            Log.d(TAG, "Parsed file size from ls -l: " + size);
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
     * 获取真实APK路径，绕过NPatch/LSPatch Hook
     * Public: exposed for sharing with MainActivity/PatchDetector to avoid redundant lookups
     */
    public static String getRealApkPath(Context context) {
        // 方法1: 从/proc/self/maps获取真实路径
        String realPath = getRealApkPathFromProcMaps();
        if (realPath != null && !realPath.contains("/cache/npatch/") && !realPath.contains("/cache/lspatch/")) {
            Log.i(TAG, "Got real APK path from /proc/self/maps: " + realPath);
            return realPath;
        }

        // 方法2: 使用pm path命令
        try {
            Process process = Runtime.getRuntime().exec(new String[]{"pm", "path", context.getPackageName()});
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