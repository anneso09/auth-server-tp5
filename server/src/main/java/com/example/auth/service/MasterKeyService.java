package com.example.auth.service;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Service de chiffrement AES-GCM des mots de passe.
 * La Master Key est injectée via la variable d'environnement APP_MASTER_KEY.
 * Elle ne doit jamais être codée en dur dans le code.
 * Format de stockage : v1:Base64(iv):Base64(ciphertext)
 */
@Service
public class MasterKeyService {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    private final SecretKey secretKey;

    public MasterKeyService() {
        String masterKey = System.getenv("APP_MASTER_KEY");
        if (masterKey == null || masterKey.isEmpty()) {
            throw new IllegalStateException("APP_MASTER_KEY non définie. L'application ne peut pas démarrer.");
        }
        // Pad ou tronque la clé à 32 bytes pour AES-256
        byte[] keyBytes = new byte[32];
        byte[] envBytes = masterKey.getBytes();
        System.arraycopy(envBytes, 0, keyBytes, 0, Math.min(envBytes.length, 32));
        this.secretKey = new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * Chiffre un mot de passe en clair.
     * @param plainPassword le mot de passe en clair
     * @return la chaîne chiffrée au format v1:Base64(iv):Base64(ciphertext)
     */
    public String encrypt(String plainPassword) throws Exception {
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);

        byte[] ciphertext = cipher.doFinal(plainPassword.getBytes("UTF-8"));

        String ivBase64 = Base64.getEncoder().encodeToString(iv);
        String ciphertextBase64 = Base64.getEncoder().encodeToString(ciphertext);

        return "v1:" + ivBase64 + ":" + ciphertextBase64;
    }

    /**
     * Déchiffre un mot de passe chiffré.
     * @param encryptedPassword la chaîne au format v1:Base64(iv):Base64(ciphertext)
     * @return le mot de passe en clair
     */
    public String decrypt(String encryptedPassword) throws Exception {
        String[] parts = encryptedPassword.split(":");
        if (parts.length != 3 || !parts[0].equals("v1")) {
            throw new IllegalArgumentException("Format de mot de passe chiffré invalide.");
        }

        byte[] iv = Base64.getDecoder().decode(parts[1]);
        byte[] ciphertext = Base64.getDecoder().decode(parts[2]);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, parameterSpec);

        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, "UTF-8");
    }
}