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

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        initViews();
        setupListeners();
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

        new Thread(() -> {
            try {
                // Get signatures from different sources
                ApkSignatureReader.SignatureInfo pmSignature =
                    ApkSignatureReader.getSignatureFromPackageManager(this);

                List<ApkSignatureReader.SignatureInfo> apkSignatures =
                    ApkSignatureReader.getSelfSignatureFromApk(this);

                // Detect patching
                PatchDetector.DetectionResult detectionResult =
                    PatchDetector.detectPatching(this);

                // Check if running under Xposed
                boolean isXposedRunning = PatchDetector.isRunningUnderXposed();
                boolean isXposedInstalled = PatchDetector.isXposedInstalled(this);
                detectionResult.isXposedDetected = isXposedRunning || isXposedInstalled;

                // Update UI
                runOnUiThread(() -> updateUI(pmSignature, apkSignatures, detectionResult));

            } catch (Exception e) {
                Log.e(TAG, "Detection error", e);
                runOnUiThread(() -> {
                    tvDetectionStatus.setText("Error: " + e.getMessage());
                });
            }
        }).start();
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
        } else {
            statusBuilder.append("✓ No tampering detected");
        }
        tvDetectionStatus.setText(statusBuilder.toString());

        // PackageManager signature
        if (pmSignature != null) {
            tvPmSignature.setText("SHA-256: " + pmSignature.sha256 + "\nSHA-1: " + pmSignature.sha1);
            tvPmSubject.setText("Subject: " + extractSubject(pmSignature.subject));
        } else {
            tvPmSignature.setText("Unable to get PackageManager signature");
            tvPmSubject.setText("");
        }

        // APK file signature
        if (apkSignatures != null && !apkSignatures.isEmpty()) {
            ApkSignatureReader.SignatureInfo apkSig = apkSignatures.get(0);
            tvApkSignature.setText("SHA-256: " + apkSig.sha256 + "\nSHA-1: " + apkSig.sha1);
            tvApkSubject.setText("Subject: " + extractSubject(apkSig.subject));
        } else {
            tvApkSignature.setText("Unable to read APK signature directly");
            tvApkSubject.setText("");
        }

        // Signature comparison
        boolean signaturesMatch = false;
        if (pmSignature != null && apkSignatures != null && !apkSignatures.isEmpty()) {
            signaturesMatch = PatchDetector.compareSignatures(
                pmSignature.sha256, apkSignatures.get(0).sha256
            );
        }

        if (signaturesMatch) {
            tvSignatureMatch.setText("✓ Signatures match - No PM hook detected");
            tvSignatureMatch.setTextColor(getColor(android.R.color.holo_green_dark));
        } else if (pmSignature != null && apkSignatures != null && !apkSignatures.isEmpty()) {
            tvSignatureMatch.setText("⚠️ Signatures DO NOT match - PM may be hooked or APK is patched!");
            tvSignatureMatch.setTextColor(getColor(android.R.color.holo_red_dark));
        } else {
            tvSignatureMatch.setText("Cannot compare - missing signature data");
            tvSignatureMatch.setTextColor(getColor(android.R.color.darker_gray));
        }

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
        if (detectionResult.originalSignatureFromConfig != null) {
            tvOriginalSignature.setText("Found in config:\n" +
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