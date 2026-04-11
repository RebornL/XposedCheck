package com.example.xposedcheck.ui;

import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.example.xposedcheck.R;
import com.example.xposedcheck.detection.PatchDetector;
import com.example.xposedcheck.utils.ApkSignatureReader;

import java.util.List;

public class MainActivity extends AppCompatActivity {
    private static final String TAG = "MainActivity";

    private TextView tvDetectionStatus;
    private TextView tvPmSignature;
    private TextView tvPmSubject;
    private TextView tvApkSignature;
    private TextView tvApkSubject;
    private TextView tvSignatureMatch;
    private TextView tvPatchDetection;
    private TextView tvOriginalSignature;
    private TextView tvConfigJson;
    private Button btnCheck;

    // Thread management - prevent leaks and re-entry
    private Thread detectionThread = null;
    private volatile boolean isActivityDestroyed = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        initViews();
        setupListeners();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        isActivityDestroyed = true;

        // Interrupt running thread to prevent memory leak
        if (detectionThread != null && detectionThread.isAlive()) {
            detectionThread.interrupt();
            Log.d(TAG, "Interrupted detection thread in onDestroy");
        }
    }

    private void initViews() {
        tvDetectionStatus = findViewById(R.id.tvDetectionStatus);
        tvPmSignature = findViewById(R.id.tvPmSignature);
        tvPmSubject = findViewById(R.id.tvPmSubject);
        tvApkSignature = findViewById(R.id.tvApkSignature);
        tvApkSubject = findViewById(R.id.tvApkSubject);
        tvSignatureMatch = findViewById(R.id.tvSignatureMatch);
        tvPatchDetection = findViewById(R.id.tvPatchDetection);
        tvOriginalSignature = findViewById(R.id.tvOriginalSignature);
        tvConfigJson = findViewById(R.id.tvConfigJson);
        btnCheck = findViewById(R.id.btnCheck);
    }

    private void setupListeners() {
        btnCheck.setOnClickListener(v -> runDetection());
    }

    private void runDetection() {
        Log.d(TAG, "Starting detection...");

        // Prevent re-entry: disable button while detection is running
        if (detectionThread != null && detectionThread.isAlive()) {
            Log.w(TAG, "Detection already running, ignoring click");
            return;
        }

        btnCheck.setEnabled(false);
        btnCheck.setText("Checking...");

        detectionThread = new Thread(() -> {
            try {
                // Pre-compute APK path and size once, share between signature reader and patch detector
                // This avoids redundant shell calls (stat, getRealApkPath)
                String sharedApkPath = ApkSignatureReader.getRealApkPath(this);
                long sharedFileSize = 0; // Will be computed by the first caller that needs it

                // Get signatures from different sources
                ApkSignatureReader.SignatureInfo pmSignature =
                    ApkSignatureReader.getSignatureFromPackageManager(this);

                List<ApkSignatureReader.SignatureInfo> apkSignatures =
                    ApkSignatureReader.getSelfSignatureFromApk(this, sharedApkPath, sharedFileSize);

                // Detect patching - share the APK path with patch detector
                // The patch detector will compute the size if not provided
                PatchDetector.DetectionResult detectionResult =
                    PatchDetector.detectPatching(this, sharedApkPath, sharedFileSize);

                // Check if running under Xposed
                boolean isXposedRunning = PatchDetector.isRunningUnderXposed();
                boolean isXposedInstalled = PatchDetector.isXposedInstalled(this);
                detectionResult.isXposedDetected = isXposedRunning || isXposedInstalled;

                // Update UI only if activity is still alive
                if (!isActivityDestroyed && !Thread.currentThread().isInterrupted()) {
                    runOnUiThread(() -> {
                        if (!isActivityDestroyed) {
                            updateUI(pmSignature, apkSignatures, detectionResult);
                            btnCheck.setEnabled(true);
                            btnCheck.setText("Check Again");
                        }
                    });
                }

            } catch (Exception e) {
                Log.e(TAG, "Detection error", e);
                if (!isActivityDestroyed && !Thread.currentThread().isInterrupted()) {
                    runOnUiThread(() -> {
                        if (!isActivityDestroyed) {
                            tvDetectionStatus.setText("Error: " + e.getMessage());
                            btnCheck.setEnabled(true);
                            btnCheck.setText("Check Again");
                        }
                    });
                }
            }
        });
        detectionThread.start();
    }

    private void updateUI(
        ApkSignatureReader.SignatureInfo pmSignature,
        List<ApkSignatureReader.SignatureInfo> apkSignatures,
        PatchDetector.DetectionResult detectionResult
    ) {
        // Detection status
        StringBuilder statusBuilder = new StringBuilder();
        if (detectionResult.isTampered()) {
            statusBuilder.append("⚠️ APP IS TAMPERED!\n\n");

            if (detectionResult.isLSPatched) {
                statusBuilder.append("• LSPatch detected\n");
            }
            if (detectionResult.isNPatched) {
                statusBuilder.append("• Npatch detected\n");
            }
            if (detectionResult.isXposedDetected) {
                statusBuilder.append("• Xposed framework detected\n");
            }

            // Show tampering type
            if (detectionResult.isLSPatched || detectionResult.isNPatched) {
                statusBuilder.append("\nSignature tampering detected!\n");
                if (detectionResult.originalCertSubject != null) {
                    statusBuilder.append("Original: ").append(extractSubject(detectionResult.originalCertSubject)).append("\n");
                }
            }
        } else {
            statusBuilder.append("✓ No tampering detected");
        }
        tvDetectionStatus.setText(statusBuilder.toString());

        // PackageManager signature
        if (pmSignature != null) {
            tvPmSignature.setText("SHA-256: " + pmSignature.sha256.substring(0, 32) + "...\nSubject: " + extractSubject(pmSignature.subject));
            tvPmSubject.setText("");  // Combined into above
        } else {
            tvPmSignature.setText("Unable to get PackageManager signature");
            tvPmSubject.setText("");
        }

        // APK file signature (current, possibly tampered)
        if (apkSignatures != null && !apkSignatures.isEmpty()) {
            ApkSignatureReader.SignatureInfo apkSig = apkSignatures.get(0);
            tvApkSignature.setText("SHA-256: " + apkSig.sha256.substring(0, 32) + "...\nSubject: " + extractSubject(apkSig.subject));
            tvApkSubject.setText("");  // Combined into above
        } else {
            tvApkSignature.setText("Unable to read APK signature directly");
            tvApkSubject.setText("");
        }

        // Signature comparison - enhanced for LSPatch/Npatch
        StringBuilder compareBuilder = new StringBuilder();

        if (detectionResult.isLSPatched || detectionResult.isNPatched) {
            // Compare current APK signature with original from config
            if (apkSignatures != null && !apkSignatures.isEmpty() && detectionResult.originalSignatureSha256 != null) {
                String currentSig = apkSignatures.get(0).sha256;
                String originalSig = detectionResult.originalSignatureSha256;
                boolean sigMatchesOriginal = currentSig.equalsIgnoreCase(originalSig);

                if (!sigMatchesOriginal) {
                    compareBuilder.append("⚠️ SIGNATURE MISMATCH!\n\n");
                    compareBuilder.append("Current APK was re-signed!\n");
                    if (detectionResult.isLSPatched) {
                        compareBuilder.append("LSPatch replaced signature with Debug cert.\n");
                    } else if (detectionResult.isNPatched) {
                        compareBuilder.append("Npatch replaced signature with NPatch cert.\n");
                    }
                }
            } else {
                // Fallback to PM vs APK comparison
                if (pmSignature != null && apkSignatures != null && !apkSignatures.isEmpty()) {
                    boolean pmMatchesApk = PatchDetector.compareSignatures(
                        pmSignature.sha256, apkSignatures.get(0).sha256);
                    if (pmMatchesApk) {
                        compareBuilder.append("PM & APK signatures match.\n");
                        compareBuilder.append("(LSPatch: APK re-signed, no PM hook)\n");
                    } else {
                        compareBuilder.append("⚠️ PM & APK signatures differ.\n");
                        compareBuilder.append("(Npatch: APK re-signed, PM hooked)\n");
                    }
                }
            }
        } else {
            // No patch detected, compare PM vs APK
            if (pmSignature != null && apkSignatures != null && !apkSignatures.isEmpty()) {
                boolean signaturesMatch = PatchDetector.compareSignatures(
                    pmSignature.sha256, apkSignatures.get(0).sha256);
                if (signaturesMatch) {
                    compareBuilder.append("✓ Signatures match - No PM hook detected");
                } else {
                    compareBuilder.append("⚠️ Signatures differ - PM may be hooked");
                }
            } else {
                compareBuilder.append("Cannot compare - missing data");
            }
        }

        tvSignatureMatch.setText(compareBuilder.toString());

        // Patch detection details
        StringBuilder patchBuilder = new StringBuilder();
        if (detectionResult.detectedIndicators != null && !detectionResult.detectedIndicators.isEmpty()) {
            for (String indicator : detectionResult.detectedIndicators) {
                patchBuilder.append(indicator).append("\n");
            }
        } else {
            patchBuilder.append("No patch indicators found in APK");
        }

        if (detectionResult.isXposedDetected) {
            patchBuilder.append("\nRuntime Xposed detection: ").append(detectionResult.isXposedDetected);
        }

        tvPatchDetection.setText(patchBuilder.toString());

        // Original signature from config
        StringBuilder originalSigBuilder = new StringBuilder();
        if (detectionResult.originalCertSubject != null) {
            originalSigBuilder.append("Original Subject:\n");
            originalSigBuilder.append(extractSubject(detectionResult.originalCertSubject)).append("\n\n");
        }
        if (detectionResult.originalSignatureSha256 != null) {
            originalSigBuilder.append("Original SHA-256:\n");
            originalSigBuilder.append(detectionResult.originalSignatureSha256.substring(0, 32)).append("...\n");
        }
        if (originalSigBuilder.length() > 0) {
            tvOriginalSignature.setText(originalSigBuilder.toString());
        } else if (detectionResult.originalSignatureFromConfig != null) {
            tvOriginalSignature.setText("Found in config (raw):\n" +
                truncateSignature(detectionResult.originalSignatureFromConfig));
        } else {
            tvOriginalSignature.setText("No original signature found in patch config");
        }

        // Config JSON
        String configJson = null;
        if (detectionResult.lspatchConfig != null) {
            configJson = "LSPatch Config:\n" + formatJson(detectionResult.lspatchConfig);
        } else if (detectionResult.npatchConfig != null) {
            configJson = "Npatch Config:\n" + formatJson(detectionResult.npatchConfig);
        }

        if (configJson != null) {
            tvConfigJson.setText(configJson);
        } else {
            tvConfigJson.setText("No patch config found");
        }
    }

    private String extractSubject(String fullSubject) {
        // Extract CN (Common Name) from subject
        if (fullSubject == null) return "Unknown";

        String[] parts = fullSubject.split(",");
        for (String part : parts) {
            if (part.contains("CN=")) {
                return part.substring(part.indexOf("CN=") + 3).trim();
            }
        }

        // If no CN, return the whole subject (truncated)
        if (fullSubject.length() > 50) {
            return fullSubject.substring(0, 50) + "...";
        }
        return fullSubject;
    }

    private String truncateSignature(String signature) {
        if (signature == null) return "null";
        if (signature.length() > 100) {
            return signature.substring(0, 50) + "\n...\n" +
                   signature.substring(signature.length() - 50);
        }
        return signature;
    }

    private String formatJson(String json) {
        try {
            if (json == null) return "null";

            StringBuilder sb = new StringBuilder();
            int indent = 0;
            boolean inString = false;

            for (char c : json.toCharArray()) {
                if (c == '"' && (sb.length() == 0 || sb.charAt(sb.length() - 1) != '\\')) {
                    inString = !inString;
                    sb.append(c);
                } else if (!inString) {
                    if (c == '{' || c == '[') {
                        sb.append(c).append('\n');
                        indent++;
                        appendIndent(sb, indent);
                    } else if (c == '}' || c == ']') {
                        sb.append('\n');
                        indent--;
                        appendIndent(sb, indent);
                        sb.append(c);
                    } else if (c == ',') {
                        sb.append(c).append('\n');
                        appendIndent(sb, indent);
                    } else if (c == ':') {
                        sb.append(c).append(' ');
                    } else if (c != ' ' && c != '\n' && c != '\r') {
                        sb.append(c);
                    }
                } else {
                    sb.append(c);
                }
            }

            return sb.toString();
        } catch (Exception e) {
            return json;
        }
    }

    private void appendIndent(StringBuilder sb, int indent) {
        for (int i = 0; i < indent; i++) {
            sb.append(' ').append(' ');
        }
    }
}