package com.bainamigo.biovault;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.text.InputType;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * BioVault — a fingerprint-locked private vault.
 *
 * Construction: the vault is one file of AES-256-GCM ciphertext. Its key
 * lives in the Android KeyStore, created with
 * setUserAuthenticationRequired(true): the key itself refuses every use
 * until the owner authenticates with a STRONG biometric. Decryption and
 * every save therefore run inside a BiometricPrompt CryptoObject —
 * there is no code path that touches plaintext without the finger.
 *
 * PIN fallback is deliberately NOT wired: a credential-authorized
 * prompt cannot release a biometric-bound key (platform rule), so the
 * finger is the only key. (Rebuilding the key to also accept device
 * credential is a key-spec choice, possible in a future version.)
 *
 * v1.3 — encrypted backup. EXPORT writes a .bvbak file sealed with a
 * password of your choosing (PBKDF2-HMAC-SHA512 -> AES-256-GCM), so it
 * can be restored after an uninstall or on a new phone, where the
 * KeyStore key no longer exists. RESTORE reads it back.
 *
 * Plain labeled buttons, everything on the surface, destructive
 * actions ask first. No INTERNET permission: nothing leaves the phone.
 * Developed by Bain Amigo.
 */
public class MainActivity extends Activity {

    private static final String KEY_ALIAS = "biovault_key";
    private static final String VAULT_FILE = "vault.bin";
    private static final String TRANSFORM = "AES/GCM/NoPadding";

    private static class Entry {
        String title, secret;
        long updated;
        Entry(String t, String s, long u) { title = t; secret = s; updated = u; }
    }

    private final List<Entry> entries = new ArrayList<>();
    private boolean unlocked = false;

    private LinearLayout lockedView, vaultView;
    private TextView capText, lockStatus, vaultStatus;
    private ListView listView;
    private EditText searchBox;
    private ArrayAdapter<String> adapter;
    private final List<Entry> shown = new ArrayList<>();

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(20), dp(20), dp(12));

        // ---------- locked view ----------
        lockedView = new LinearLayout(this);
        lockedView.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("BioVault");
        title.setTextSize(28);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        lockedView.addView(title);
        TextView sub = new TextView(this);
        sub.setText("Your private vault, sealed by your fingerprint.");
        lockedView.addView(sub);
        capText = new TextView(this);
        capText.setPadding(0, dp(16), 0, dp(8));
        capText.setTextSize(15);
        lockedView.addView(capText);
        Button unlockBtn = new Button(this);
        unlockBtn.setText("UNLOCK WITH FINGERPRINT");
        unlockBtn.setOnClickListener(v -> unlock());
        lockedView.addView(unlockBtn);
        lockStatus = new TextView(this);
        lockStatus.setPadding(0, dp(10), 0, 0);
        lockedView.addView(lockStatus);
        Button restoreLockedBtn = new Button(this);
        restoreLockedBtn.setText("RESTORE FROM BACKUP");
        restoreLockedBtn.setOnClickListener(v -> startRestore());
        lockedView.addView(restoreLockedBtn);
        Button resetBtn = new Button(this);
        resetBtn.setText("RESET VAULT (deletes everything)");
        resetBtn.setOnClickListener(v -> confirmReset());
        lockedView.addView(resetBtn);
        root.addView(lockedView);

        // ---------- vault view ----------
        vaultView = new LinearLayout(this);
        vaultView.setOrientation(LinearLayout.VERTICAL);
        vaultView.setVisibility(View.GONE);
        vaultStatus = new TextView(this);
        vaultStatus.setTextSize(15);
        vaultView.addView(vaultStatus);
        searchBox = new EditText(this);
        searchBox.setHint("Search — narrows as you type");
        searchBox.setSingleLine(true);
        searchBox.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b2, int c) {}
            public void onTextChanged(CharSequence s, int a, int b2, int c) { refreshList(); }
            public void afterTextChanged(android.text.Editable s) {}
        });
        vaultView.addView(searchBox);
        listView = new ListView(this);
        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, new ArrayList<String>());
        listView.setAdapter(adapter);
        listView.setOnItemClickListener((p, v, pos, id) -> editDialog(shown.get(pos)));
        vaultView.addView(listView, new LinearLayout.LayoutParams(-1, 0, 1f));
        LinearLayout row = new LinearLayout(this);
        Button addBtn = new Button(this); addBtn.setText("ADD ENTRY");
        addBtn.setOnClickListener(v -> editDialog(null));
        Button saveBtn = new Button(this); saveBtn.setText("SAVE & SEAL");
        saveBtn.setOnClickListener(v -> save());
        Button lockBtn = new Button(this); lockBtn.setText("LOCK");
        lockBtn.setOnClickListener(v -> lock("Locked."));
        row.addView(addBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        row.addView(saveBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        row.addView(lockBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        vaultView.addView(row);
        LinearLayout row2 = new LinearLayout(this);
        Button exportBtn = new Button(this); exportBtn.setText("EXPORT BACKUP");
        exportBtn.setOnClickListener(v -> startExport());
        Button restoreBtn = new Button(this); restoreBtn.setText("RESTORE");
        restoreBtn.setOnClickListener(v -> startRestore());
        row2.addView(exportBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        row2.addView(restoreBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        vaultView.addView(row2);
        root.addView(vaultView);

        TextView footer = new TextView(this);
        footer.setText("Developed by Bain Amigo");
        footer.setGravity(android.view.Gravity.CENTER);
        footer.setPadding(0, dp(10), 0, 0);
        root.addView(footer);

        setContentView(root);
        refreshCapabilities();
    }

    // ================= capability readout =================

    private String biometricStatusText(int code) {
        switch (code) {
            case BiometricManager.BIOMETRIC_SUCCESS: return "READY";
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED: return "NONE ENROLLED";
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE: return "NO HARDWARE";
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE: return "UNAVAILABLE";
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED: return "SECURITY UPDATE REQUIRED";
            default: return "STATUS " + code;
        }
    }

    private void refreshCapabilities() {
        PackageManager pm = getPackageManager();
        BiometricManager bm = getSystemService(BiometricManager.class);
        int strong = Build.VERSION.SDK_INT >= 30
                ? bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                : bm.canAuthenticate();
        KeyguardManager kg = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        File f = new File(getFilesDir(), VAULT_FILE);
        StringBuilder s = new StringBuilder();
        s.append("Fingerprint sensor: ")
         .append(pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT) ? "YES" : "NO").append('\n');
        s.append("Face hardware: ")
         .append(pm.hasSystemFeature(PackageManager.FEATURE_FACE) ? "YES" : "NO").append('\n');
        s.append("Strong biometric: ").append(biometricStatusText(strong)).append('\n');
        s.append("Device PIN/pattern set: ")
         .append(kg != null && kg.isDeviceSecure() ? "YES" : "NO").append('\n');
        s.append("Vault file: ").append(f.exists()
                ? "sealed (" + f.length() + " bytes)" : "not created yet");
        capText.setText(s.toString());
    }

    // ================= crypto =================

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return (SecretKey) ks.getKey(KEY_ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .build());
        return kg.generateKey();
    }

    private Cipher encryptCipher() throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
        return c;
    }

    private Cipher decryptCipher(byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.DECRYPT_MODE, getOrCreateKey(), new GCMParameterSpec(128, iv));
        return c;
    }

    private interface CipherUse { void run(Cipher authed) throws Exception; }

    /** Runs {@code use} with a cipher released by the owner's fingerprint. */
    private void withAuthedCipher(Cipher cipher, String title, String subtitle,
                                  TextView status, CipherUse use) {
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
                .setTitle(title)
                .setSubtitle(subtitle);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        } else {
            // Framework API 29: setNegativeButton (the "Text" variant
            // of the name exists only in AndroidX).
            b.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> {});
        }
        BiometricPrompt prompt = b.build();
        Executor exec = getMainExecutor();
        prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                new CancellationSignal(), exec,
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationError(int code, CharSequence msg) {
                        status.setText("Authentication stopped: " + msg);
                    }
                    @Override public void onAuthenticationFailed() {
                        status.setText("Fingerprint not recognized — the prompt is still open, try again.");
                    }
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                        try {
                            use.run(r.getCryptoObject().getCipher());
                        } catch (Exception e) {
                            status.setText("Sealed-key error: " + e.getClass().getSimpleName()
                                    + " — " + e.getMessage());
                        }
                    }
                });
    }

    // ================= vault file =================

    private byte[] readAll(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        byte[] data = new byte[(int) f.length()];
        int off = 0, n;
        while ((n = in.read(data, off, data.length - off)) > 0) off += n;
        in.close();
        return data;
    }

    private void writeAll(File f, byte[] data) throws Exception {
        FileOutputStream out = new FileOutputStream(f);
        out.write(data);
        out.close();
    }

    private void sealAndWrite(Cipher authed, byte[] plain, TextView status, String okMsg) throws Exception {
        byte[] ct = authed.doFinal(plain);
        byte[] iv = authed.getIV();
        byte[] file = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, file, 0, iv.length);
        System.arraycopy(ct, 0, file, iv.length, ct.length);
        writeAll(new File(getFilesDir(), VAULT_FILE), file);
        status.setText(okMsg);
        refreshCapabilities();
    }

    // ================= flows =================

    private void unlock() {
        File f = new File(getFilesDir(), VAULT_FILE);
        try {
            if (!f.exists()) {
                Cipher c = encryptCipher();
                withAuthedCipher(c, "Create your vault",
                        "Your fingerprint becomes the only key",
                        lockStatus, authed -> {
                            sealAndWrite(authed, "[]".getBytes(StandardCharsets.UTF_8),
                                    lockStatus, "Vault created and sealed.");
                            entries.clear();
                            showVault("Vault created — empty. Add your first entry.");
                        });
                return;
            }
            byte[] file = readAll(f);
            if (file.length < 13) { lockStatus.setText("Vault file is damaged (too short)."); return; }
            byte[] iv = new byte[12];
            System.arraycopy(file, 0, iv, 0, 12);
            byte[] ct = new byte[file.length - 12];
            System.arraycopy(file, 12, ct, 0, ct.length);
            Cipher c;
            try {
                c = decryptCipher(iv);
            } catch (KeyPermanentlyInvalidatedException e) {
                lockStatus.setText("The key was invalidated (a new fingerprint was enrolled?). "
                        + "The old vault cannot be opened — RESET VAULT to start over.");
                return;
            }
            withAuthedCipher(c, "Unlock BioVault", "Touch the sensor to open your vault",
                    lockStatus, authed -> {
                        byte[] plain = authed.doFinal(ct);
                        parseEntries(new String(plain, StandardCharsets.UTF_8));
                        showVault("Unlocked — " + entries.size() + " "
                                + (entries.size() == 1 ? "entry." : "entries."));
                    });
        } catch (Exception e) {
            lockStatus.setText("Unlock failed: " + e.getClass().getSimpleName() + " — " + e.getMessage());
        }
    }

    private void save() { save("Authenticate to save changes"); }

    private void save(String subtitle) {
        if (!unlocked) return;
        try {
            Cipher c = encryptCipher();
            byte[] plain = serializeEntries().getBytes(StandardCharsets.UTF_8);
            withAuthedCipher(c, "Seal the vault", subtitle,
                    vaultStatus, authed ->
                        sealAndWrite(authed, plain, vaultStatus,
                                "Saved and sealed — the file on disk is ciphertext."));
        } catch (Exception e) {
            vaultStatus.setText("Save failed: " + e.getClass().getSimpleName() + " — " + e.getMessage());
        }
    }

    /**
     * Identity check with no cipher attached (v1.1): proves the owner
     * is present for a destructive act before anything changes.
     * Gates entry deletion (v1.1) and vault reset (v1.2).
     */
    private void authOnly(String title, String subtitle, TextView status, Runnable onOk) {
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
                .setTitle(title)
                .setSubtitle(subtitle);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        } else {
            b.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> {});
        }
        b.build().authenticate(new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationError(int code, CharSequence msg) {
                        status.setText("Not done — authentication stopped: " + msg);
                    }
                    @Override public void onAuthenticationFailed() {
                        status.setText("Fingerprint not recognized — the prompt is still open, try again.");
                    }
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                        onOk.run();
                    }
                });
    }

    private void showVault(String msg) {
        unlocked = true;
        lockedView.setVisibility(View.GONE);
        vaultView.setVisibility(View.VISIBLE);
        vaultStatus.setText(msg);
        refreshList();
    }

    private void lock(String msg) {
        unlocked = false;
        entries.clear();
        shown.clear();
        adapter.clear();
        adapter.notifyDataSetChanged();
        if (searchBox != null) searchBox.setText("");
        vaultView.setVisibility(View.GONE);
        lockedView.setVisibility(View.VISIBLE);
        lockStatus.setText(msg);
        refreshCapabilities();
    }

    @Override protected void onUserLeaveHint() {
        super.onUserLeaveHint();
        if (unlocked && !externalLaunch) lock("Auto-locked — you left the app.");
    }

    private void confirmReset() {
        new AlertDialog.Builder(this)
            .setTitle("Reset vault?")
            .setMessage("This deletes the sealed vault file AND its key. "
                    + "Every entry is lost forever. There is no recovery.")
            .setNegativeButton("Cancel", null)
            // v1.2: the destructive act itself is gated by biometrics —
            // the dialog only asks; the finger decides.
            .setPositiveButton("Delete everything", (d, w) ->
                authOnly("Prove it's you before the vault is wiped",
                        "Reset deletes the sealed file and its key — forever.",
                        lockStatus, this::doReset))
            .show();
    }

    private void doReset() {
        try {
            new File(getFilesDir(), VAULT_FILE).delete();
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS);
            if (unlocked) lock("Vault reset.");
            lockStatus.setText("Vault reset — no file, no key.");
            refreshCapabilities();
        } catch (Exception e) {
            lockStatus.setText("Reset failed: " + e.getMessage());
        }
    }


    // ================= encrypted backup (v1.3) =================
    //
    // File layout (.bvbak):
    //   "BVBK1" | iterations (4 bytes) | salt (16) | iv (12) | ciphertext+tag
    // Key = PBKDF2-HMAC-SHA512(password, salt, iterations) -> 256 bits.
    // Cipher = AES-256-GCM; the header (magic+iterations+salt) is bound in
    // as authenticated data, so tampering with it fails the tag check.
    // The password never touches disk and is wiped from memory after use.

    private static final byte[] BK_MAGIC = "BVBK1".getBytes(StandardCharsets.US_ASCII);
    private static final int BK_ITER = 210000;
    private static final int BK_HEADER = 5 + 4 + 16;
    private static final int BK_MAX_BYTES = 8 * 1024 * 1024;
    private static final int REQ_EXPORT = 101, REQ_RESTORE = 102;

    private byte[] pendingBackup;
    private boolean externalLaunch = false;

    private TextView statusNow() { return unlocked ? vaultStatus : lockStatus; }

    private char[] readPassword(EditText et) {
        char[] pw = new char[et.length()];
        et.getText().getChars(0, pw.length, pw, 0);
        return pw;
    }

    private SecretKeySpec deriveBackupKey(char[] pw, byte[] salt, int iter) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pw, salt, iter, 256);
        try {
            byte[] k = SecretKeyFactory.getInstance("PBKDF2withHmacSHA512")
                    .generateSecret(spec).getEncoded();
            return new SecretKeySpec(k, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private byte[] buildBackup(char[] pw, String json) throws Exception {
        SecureRandom rnd = new SecureRandom();
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        rnd.nextBytes(salt);
        rnd.nextBytes(iv);
        byte[] header = new byte[BK_HEADER];
        System.arraycopy(BK_MAGIC, 0, header, 0, BK_MAGIC.length);
        ByteBuffer.wrap(header, BK_MAGIC.length, 4).putInt(BK_ITER);
        System.arraycopy(salt, 0, header, BK_MAGIC.length + 4, 16);
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.ENCRYPT_MODE, deriveBackupKey(pw, salt, BK_ITER),
                new GCMParameterSpec(128, iv));
        c.updateAAD(header);
        byte[] ct = c.doFinal(json.getBytes(StandardCharsets.UTF_8));
        byte[] file = new byte[header.length + iv.length + ct.length];
        System.arraycopy(header, 0, file, 0, header.length);
        System.arraycopy(iv, 0, file, header.length, iv.length);
        System.arraycopy(ct, 0, file, header.length + iv.length, ct.length);
        return file;
    }

    /** Returns the plaintext JSON; throws BadPaddingException on a wrong password. */
    private String openBackup(char[] pw, byte[] file) throws Exception {
        if (file.length < BK_HEADER + 12 + 16
                || !Arrays.equals(Arrays.copyOf(file, BK_MAGIC.length), BK_MAGIC)) {
            throw new IllegalArgumentException("not a BioVault backup file");
        }
        int iter = ByteBuffer.wrap(file, BK_MAGIC.length, 4).getInt();
        if (iter < 100000 || iter > 2000000) {
            throw new IllegalArgumentException("backup header is damaged");
        }
        byte[] header = Arrays.copyOf(file, BK_HEADER);
        byte[] salt = Arrays.copyOfRange(file, BK_MAGIC.length + 4, BK_HEADER);
        byte[] iv = Arrays.copyOfRange(file, BK_HEADER, BK_HEADER + 12);
        byte[] ct = Arrays.copyOfRange(file, BK_HEADER + 12, file.length);
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.DECRYPT_MODE, deriveBackupKey(pw, salt, iter),
                new GCMParameterSpec(128, iv));
        c.updateAAD(header);
        return new String(c.doFinal(ct), StandardCharsets.UTF_8);
    }

    private void launchPicker(Intent i, int req) {
        externalLaunch = true;                       // our own picker must not auto-lock us
        i.addFlags(Intent.FLAG_ACTIVITY_NO_USER_ACTION);
        startActivityForResult(i, req);
    }

    // ---- export ----

    private void startExport() {
        if (!unlocked) return;
        authOnly("Export backup",
                "Prove it's you before a copy of your secrets leaves the vault",
                vaultStatus, this::askExportPassword);
    }

    private void askExportPassword() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), 0);
        TextView warn = new TextView(this);
        warn.setText("Choose a backup password (8+ characters). It is the ONLY key to the "
                + "backup file — there is no recovery if you forget it.");
        EditText pw1 = new EditText(this);
        pw1.setHint("Backup password");
        pw1.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText pw2 = new EditText(this);
        pw2.setHint("Repeat password");
        pw2.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(warn);
        box.addView(pw1);
        box.addView(pw2);
        new AlertDialog.Builder(this)
            .setTitle("Encrypt the backup")
            .setView(box)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Export", (d, w) -> {
                char[] a = readPassword(pw1), b = readPassword(pw2);
                boolean same = Arrays.equals(a, b);
                Arrays.fill(b, '\0');
                if (a.length < 8 || !same) {
                    Arrays.fill(a, '\0');
                    vaultStatus.setText(a.length < 8 && same
                            ? "Password too short — nothing exported."
                            : "Passwords did not match — nothing exported.");
                    return;
                }
                runExport(a);
            })
            .show();
    }

    private void runExport(char[] pw) {
        final String json;
        try { json = serializeEntries(); }
        catch (Exception e) {
            Arrays.fill(pw, '\0');
            vaultStatus.setText("Export failed: " + e.getMessage());
            return;
        }
        vaultStatus.setText("Encrypting backup… a few seconds.");
        new Thread(() -> {
            try {
                byte[] file = buildBackup(pw, json);
                runOnUiThread(() -> {
                    pendingBackup = file;
                    Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("application/octet-stream");
                    i.putExtra(Intent.EXTRA_TITLE, "BioVault-backup-"
                            + new SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(new Date())
                            + ".bvbak");
                    launchPicker(i, REQ_EXPORT);
                });
            } catch (Exception e) {
                runOnUiThread(() -> vaultStatus.setText("Export failed: "
                        + e.getClass().getSimpleName() + " — " + e.getMessage()));
            } finally {
                Arrays.fill(pw, '\0');
            }
        }).start();
    }

    // ---- restore ----

    private void startRestore() {
        if (!unlocked && new File(getFilesDir(), VAULT_FILE).exists()) {
            lockStatus.setText("A vault already exists on this phone. Unlock it and use "
                    + "RESTORE inside (it merges), or RESET VAULT first to start clean.");
            return;
        }
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        launchPicker(i, REQ_RESTORE);
    }

    private void askRestorePassword(byte[] file) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), 0);
        EditText pw = new EditText(this);
        pw.setHint("Backup password");
        pw.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(pw);
        TextView st = statusNow();
        new AlertDialog.Builder(this)
            .setTitle("Open the backup")
            .setView(box)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Restore", (d, w) -> {
                char[] p = readPassword(pw);
                st.setText("Opening backup… a few seconds.");
                new Thread(() -> {
                    try {
                        List<Entry> list = parseList(openBackup(p, file));
                        runOnUiThread(() -> applyRestore(list));
                    } catch (BadPaddingException e) {
                        runOnUiThread(() -> st.setText(
                                "Wrong password, or the file was changed — nothing restored."));
                    } catch (IllegalArgumentException e) {
                        runOnUiThread(() -> st.setText("Not restored: " + e.getMessage() + "."));
                    } catch (Exception e) {
                        runOnUiThread(() -> st.setText("Restore failed: "
                                + e.getClass().getSimpleName() + " — " + e.getMessage()));
                    } finally {
                        Arrays.fill(p, '\0');
                    }
                }).start();
            })
            .show();
    }

    private void applyRestore(List<Entry> incoming) {
        if (unlocked) {
            // Merge: skip exact duplicates (same title AND secret), keep the rest.
            int added = 0;
            for (Entry n : incoming) {
                boolean dup = false;
                for (Entry e : entries) {
                    if (e.title.equals(n.title) && e.secret.equals(n.secret)) { dup = true; break; }
                }
                if (!dup) { entries.add(n); added++; }
            }
            refreshList();
            vaultStatus.setText("Backup opened: " + added + " added, "
                    + (incoming.size() - added) + " duplicates skipped — sealing…");
            save("Authenticate to seal the restored entries");
            return;
        }
        // No vault on this phone yet: create one, owned by THIS phone's fingerprint.
        try {
            Cipher c = encryptCipher();
            withAuthedCipher(c, "Create your vault",
                    "Your fingerprint becomes the key for the restored entries",
                    lockStatus, authed -> {
                        entries.clear();
                        entries.addAll(incoming);
                        sealAndWrite(authed, serializeEntries().getBytes(StandardCharsets.UTF_8),
                                lockStatus, "Restored and sealed.");
                        showVault("Restored — " + entries.size() + " "
                                + (entries.size() == 1 ? "entry." : "entries."));
                    });
        } catch (Exception e) {
            lockStatus.setText("Restore failed: " + e.getClass().getSimpleName()
                    + " — " + e.getMessage());
        }
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ_EXPORT && req != REQ_RESTORE) return;
        externalLaunch = false;
        TextView st = statusNow();
        if (res != RESULT_OK || data == null || data.getData() == null) {
            if (pendingBackup != null) { Arrays.fill(pendingBackup, (byte) 0); pendingBackup = null; }
            st.setText("Cancelled — nothing written or read.");
            return;
        }
        Uri uri = data.getData();
        if (req == REQ_EXPORT) {
            try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                out.write(pendingBackup);
                st.setText("Backup saved (" + pendingBackup.length + " bytes). Keep the file "
                        + "AND the password — you need both.");
            } catch (Exception e) {
                st.setText("Could not write the backup: " + e.getClass().getSimpleName()
                        + " — " + e.getMessage());
            } finally {
                if (pendingBackup != null) { Arrays.fill(pendingBackup, (byte) 0); pendingBackup = null; }
            }
        } else {
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int n;
                while ((n = in.read(chunk)) > 0) {
                    buf.write(chunk, 0, n);
                    if (buf.size() > BK_MAX_BYTES) throw new IllegalArgumentException("file is too large to be a backup");
                }
                askRestorePassword(buf.toByteArray());
            } catch (Exception e) {
                st.setText("Could not read that file: " + e.getMessage());
            }
        }
    }

    // ================= entries =================

    private List<Entry> parseList(String json) throws Exception {
        List<Entry> out = new ArrayList<>();
        JSONArray arr = new JSONArray(json);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            out.add(new Entry(o.optString("t"), o.optString("s"), o.optLong("u")));
        }
        return out;
    }

    private void parseEntries(String json) throws Exception {
        entries.clear();
        entries.addAll(parseList(json));
    }

    private String serializeEntries() throws Exception {
        JSONArray arr = new JSONArray();
        for (Entry e : entries) {
            JSONObject o = new JSONObject();
            o.put("t", e.title);
            o.put("s", e.secret);
            o.put("u", e.updated);
            arr.put(o);
        }
        return arr.toString();
    }

    private void refreshList() {
        if (!unlocked) return;
        String q = searchBox.getText().toString().toLowerCase().trim();
        shown.clear();
        List<String> titles = new ArrayList<>();
        for (Entry e : entries) {
            if (q.isEmpty() || e.title.toLowerCase().contains(q)
                    || e.secret.toLowerCase().contains(q)) {
                shown.add(e);
                titles.add(e.title);
            }
        }
        adapter.clear();
        adapter.addAll(titles);
        adapter.notifyDataSetChanged();
    }

    private void editDialog(Entry existing) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), 0);
        EditText titleIn = new EditText(this);
        titleIn.setHint("Title (e.g. Garage code)");
        titleIn.setSingleLine(true);
        EditText secretIn = new EditText(this);
        secretIn.setHint("Secret text");
        secretIn.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        secretIn.setMinLines(3);
        if (existing != null) {
            titleIn.setText(existing.title);
            secretIn.setText(existing.secret);
        }
        box.addView(titleIn);
        box.addView(secretIn);
        AlertDialog.Builder b = new AlertDialog.Builder(this)
            .setTitle(existing == null ? "New entry" : "Entry")
            .setView(box)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Apply", (d, w) -> {
                String t = titleIn.getText().toString().trim();
                String s = secretIn.getText().toString();
                if (t.isEmpty()) {
                    vaultStatus.setText("Entry needs a title — nothing applied.");
                    return;
                }
                if (existing == null) entries.add(new Entry(t, s, System.currentTimeMillis()));
                else { existing.title = t; existing.secret = s; existing.updated = System.currentTimeMillis(); }
                refreshList();
                save();
            });
        if (existing != null) {
            b.setNeutralButton("Delete", (d, w) -> {
                new AlertDialog.Builder(this)
                    .setTitle("Delete this entry?")
                    .setMessage("“" + existing.title + "” — deleting asks for your fingerprint first, "
                            + "then the vault is re-sealed without it. This cannot be undone.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Delete", (d2, w2) -> {
                        // v1.1: biometrics gate the destructive act itself.
                        // Nothing is removed until the owner proves present;
                        // the re-seal that follows is a second, separate
                        // prompt (releasing the key is a different act
                        // from proving identity).
                        authOnly("Delete entry", "Prove it's you before anything is destroyed",
                                vaultStatus, () -> {
                                    entries.remove(existing);
                                    refreshList();
                                    vaultStatus.setText("Entry removed from the list — sealing the vault without it…");
                                    save("Authenticate to seal the vault without the deleted entry");
                                });
                    })
                    .show();
            });
        }
        b.show();
    }
}
