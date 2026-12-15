package com.bainamigo.biovault;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.text.InputType;
import android.util.Base64;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;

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
 * Plain labeled buttons, everything on the surface, destructive
 * actions ask first. No INTERNET permission: nothing leaves the phone.
 *
 * Backup (v1.3): the KeyStore key dies with an uninstall, so the vault
 * file alone can never be a backup. Export therefore re-encrypts the
 * entries under a key derived from a backup passphrase the owner sets
 * (PBKDF2WithHmacSHA256, 200k rounds, random salt) with AES-256-GCM,
 * and writes that envelope through the system file picker. Restore
 * reverses it: passphrase opens the envelope (the GCM tag is the
 * proof), then the entries are sealed into this install's vault under
 * this device's KeyStore key. The backup file is ciphertext — its
 * safety is the passphrase's strength.
 * Developed by Bain Amigo.
 */
public class MainActivity extends Activity {

    private static final String KEY_ALIAS = "biovault_key";
    private static final String VAULT_FILE = "vault.bin";
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private static final int REQ_EXPORT_CREATE = 9101;
    private static final int REQ_RESTORE_OPEN = 9102;
    private static final int BACKUP_ITER = 200_000;

    private byte[] pendingExport = null;
    private boolean pickerOpen = false;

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
        Button restoreBtn = new Button(this);
        restoreBtn.setText("RESTORE BACKUP");
        restoreBtn.setOnClickListener(v -> startRestore());
        lockedView.addView(restoreBtn);
        lockStatus = new TextView(this);
        lockStatus.setPadding(0, dp(10), 0, 0);
        lockedView.addView(lockStatus);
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
        Button restoreBtn2 = new Button(this); restoreBtn2.setText("RESTORE BACKUP");
        restoreBtn2.setOnClickListener(v -> startRestore());
        row2.addView(exportBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        row2.addView(restoreBtn2, new LinearLayout.LayoutParams(0, -2, 1f));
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
        }
        // Negative button always: Android 13 OEM builds reject the
        // prompt without it ("Negative text must be set and
        // non-empty", Philippines field test 2026-12-15).
        b.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> {});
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
        }
        b.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> {});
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
        // A system file picker is not "leaving" — the export/restore
        // round trip must not auto-lock the vault mid-flight (the
        // SafeSpace grace, applied here as one flag).
        if (unlocked && !pickerOpen) lock("Auto-locked — you left the app.");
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

    // ================= backup: export / restore (v1.3) =================

    private TextView activeStatus() { return unlocked ? vaultStatus : lockStatus; }

    private SecretKey deriveBackupKey(char[] pass, byte[] salt, int iter) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return f.generateSecret(new PBEKeySpec(pass, salt, iter, 256));
    }

    private void startExport() {
        if (!unlocked) return;
        // Secrets leaving the vault in any form deserve the finger first.
        authOnly("Export backup", "Prove it's you before a backup is made",
                vaultStatus, this::exportPassphraseDialog);
    }

    private void exportPassphraseDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), 0);
        EditText p1 = new EditText(this);
        p1.setHint("Backup passphrase (8+ characters)");
        p1.setSingleLine(true);
        p1.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText p2 = new EditText(this);
        p2.setHint("Repeat the passphrase");
        p2.setSingleLine(true);
        p2.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(p1);
        box.addView(p2);
        new AlertDialog.Builder(this)
            .setTitle("Set the backup passphrase")
            .setMessage("The backup file is encrypted with this passphrase — "
                    + "not with your fingerprint. Without it, the backup can "
                    + "never be opened. There is no recovery.")
            .setView(box)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Make backup", (d, w) -> {
                String a = p1.getText().toString(), b = p2.getText().toString();
                if (a.length() < 8) {
                    vaultStatus.setText("Passphrase too short (8+) — no backup made.");
                    return;
                }
                if (!a.equals(b)) {
                    vaultStatus.setText("Passphrases do not match — no backup made.");
                    return;
                }
                try {
                    SecureRandom rnd = new SecureRandom();
                    byte[] salt = new byte[16];
                    rnd.nextBytes(salt);
                    SecretKey key = deriveBackupKey(a.toCharArray(), salt, BACKUP_ITER);
                    Cipher c = Cipher.getInstance(TRANSFORM);
                    c.init(Cipher.ENCRYPT_MODE, key);
                    byte[] ct = c.doFinal(serializeEntries().getBytes(StandardCharsets.UTF_8));
                    JSONObject env = new JSONObject();
                    env.put("app", "BioVault");
                    env.put("kind", "backup");
                    env.put("v", 1);
                    env.put("kdf", "PBKDF2WithHmacSHA256");
                    env.put("iter", BACKUP_ITER);
                    env.put("salt", Base64.encodeToString(salt, Base64.NO_WRAP));
                    env.put("iv", Base64.encodeToString(c.getIV(), Base64.NO_WRAP));
                    env.put("data", Base64.encodeToString(ct, Base64.NO_WRAP));
                    pendingExport = env.toString().getBytes(StandardCharsets.UTF_8);
                    Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("application/json");
                    i.putExtra(Intent.EXTRA_TITLE, "biovault-backup.json");
                    pickerOpen = true;
                    startActivityForResult(i, REQ_EXPORT_CREATE);
                } catch (Exception e) {
                    vaultStatus.setText("Backup failed: " + e.getClass().getSimpleName()
                            + " — " + e.getMessage());
                }
            })
            .show();
    }

    private void startRestore() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        pickerOpen = true;
        startActivityForResult(i, REQ_RESTORE_OPEN);
    }

    private void restorePassphraseDialog(final String envelopeJson) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), 0);
        EditText p1 = new EditText(this);
        p1.setHint("Backup passphrase");
        p1.setSingleLine(true);
        p1.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(p1);
        new AlertDialog.Builder(this)
            .setTitle("Open the backup")
            .setView(box)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Open", (d, w) -> {
                try {
                    JSONObject env = new JSONObject(envelopeJson);
                    if (!"BioVault".equals(env.optString("app"))
                            || !"backup".equals(env.optString("kind"))) {
                        activeStatus().setText("That file is not a BioVault backup.");
                        return;
                    }
                    byte[] salt = Base64.decode(env.getString("salt"), Base64.NO_WRAP);
                    byte[] iv = Base64.decode(env.getString("iv"), Base64.NO_WRAP);
                    byte[] ct = Base64.decode(env.getString("data"), Base64.NO_WRAP);
                    int iter = env.optInt("iter", BACKUP_ITER);
                    SecretKey key = deriveBackupKey(
                            p1.getText().toString().toCharArray(), salt, iter);
                    Cipher c = Cipher.getInstance(TRANSFORM);
                    c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
                    // A wrong passphrase fails here, at the GCM tag —
                    // nothing is parsed, nothing is written.
                    byte[] plain = c.doFinal(ct);
                    final String json = new String(plain, StandardCharsets.UTF_8);
                    final int count = new JSONArray(json).length();
                    if (!entries.isEmpty()) {
                        new AlertDialog.Builder(this)
                            .setTitle("Replace the current vault?")
                            .setMessage("The backup holds " + count + " "
                                    + (count == 1 ? "entry" : "entries")
                                    + ". Restoring replaces the " + entries.size()
                                    + " in this vault. This cannot be undone.")
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Replace", (d2, w2) -> sealRestored(json))
                            .show();
                    } else {
                        sealRestored(json);
                    }
                } catch (Exception e) {
                    activeStatus().setText("Restore failed: " + e.getClass().getSimpleName()
                            + " — wrong passphrase, or the file is damaged.");
                }
            })
            .show();
    }

    /** Seals restored entries under this device's KeyStore key — the
     *  fingerprint prompt is the gate, as for every save. */
    private void sealRestored(final String json) {
        try {
            Cipher c = encryptCipher();
            final byte[] plain = json.getBytes(StandardCharsets.UTF_8);
            withAuthedCipher(c, "Seal the restored vault",
                    "Your fingerprint seals the backup into this device",
                    activeStatus(), authed -> {
                        sealAndWrite(authed, plain, activeStatus(), "Restored and sealed.");
                        parseEntries(json);
                        showVault("Restored — " + entries.size() + " "
                                + (entries.size() == 1 ? "entry." : "entries."));
                    });
        } catch (Exception e) {
            activeStatus().setText("Restore failed: " + e.getClass().getSimpleName()
                    + " — " + e.getMessage());
        }
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        pickerOpen = false;
        if (result != RESULT_OK || data == null || data.getData() == null) {
            if (req == REQ_EXPORT_CREATE) pendingExport = null;
            return;
        }
        Uri uri = data.getData();
        try {
            if (req == REQ_EXPORT_CREATE && pendingExport != null) {
                java.io.OutputStream out = getContentResolver().openOutputStream(uri);
                out.write(pendingExport);
                out.close();
                pendingExport = null;
                activeStatus().setText("Backup written — the file is ciphertext. "
                        + "Keep the passphrase; without it the backup is sealed forever.");
            } else if (req == REQ_RESTORE_OPEN) {
                InputStream in = getContentResolver().openInputStream(uri);
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int n;
                while ((n = in.read(chunk)) > 0) buf.write(chunk, 0, n);
                in.close();
                restorePassphraseDialog(new String(buf.toByteArray(), StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            activeStatus().setText("File error: " + e.getClass().getSimpleName()
                    + " — " + e.getMessage());
        }
    }

    // ================= entries =================

    private void parseEntries(String json) throws Exception {
        entries.clear();
        JSONArray arr = new JSONArray(json);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            entries.add(new Entry(o.optString("t"), o.optString("s"), o.optLong("u")));
        }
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
