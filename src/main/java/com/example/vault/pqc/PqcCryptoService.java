package com.example.vault.pqc;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.NamedParameterSpec;
import java.util.Base64;

/**
 * Native Java 25 LTS Post-Quantum Cryptography (zero external crypto dependencies).
 *
 * 1. ML-KEM-768 (FIPS 203 / JEP 496) + AES-256-GCM:
 *    Protects secrets at rest against "Harvest Now, Decrypt Later" quantum attacks.
 *    Each secret gets a fresh ML-KEM encapsulated 256-bit shared secret and random 96-bit GCM IV.
 *
 * 2. ML-DSA-65 (FIPS 204 / JEP 497):
 *    Provides quantum-resistant digital signatures for tamper-evident audit receipts.
 */
@Service
public class PqcCryptoService {

    public static final String KEM_ALGORITHM = "ML-KEM-768";
    public static final String DSA_ALGORITHM = "ML-DSA-65";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private final KeyPair mlKemKeyPair;
    private final KeyPair mlDsaKeyPair;
    private final SecureRandom secureRandom = new SecureRandom();

    public record EncryptedEnvelope(String kemCiphertext, String iv, String ciphertext) {}

    public PqcCryptoService() throws GeneralSecurityException {
        KeyPairGenerator kemGen = KeyPairGenerator.getInstance("ML-KEM");
        kemGen.initialize(NamedParameterSpec.ML_KEM_768);
        this.mlKemKeyPair = kemGen.generateKeyPair();

        KeyPairGenerator dsaGen = KeyPairGenerator.getInstance("ML-DSA");
        dsaGen.initialize(NamedParameterSpec.ML_DSA_65);
        this.mlDsaKeyPair = dsaGen.generateKeyPair();
    }

    public EncryptedEnvelope encrypt(String plaintext) {
        try {
            KEM kem = KEM.getInstance("ML-KEM");
            KEM.Encapsulator encapsulator = kem.newEncapsulator(mlKemKeyPair.getPublic());
            KEM.Encapsulated encapsulated = encapsulator.encapsulate(0, 32, "AES");

            SecretKey aesKey = encapsulated.key();
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            byte[] encryptedBytes = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            return new EncryptedEnvelope(
                    Base64.getEncoder().encodeToString(encapsulated.encapsulation()),
                    Base64.getEncoder().encodeToString(iv),
                    Base64.getEncoder().encodeToString(encryptedBytes)
            );
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PQC ML-KEM encryption failed", e);
        }
    }

    public String decrypt(String kemCiphertextB64, String ivB64, String ciphertextB64) {
        try {
            byte[] kemCiphertext = Base64.getDecoder().decode(kemCiphertextB64);
            byte[] iv = Base64.getDecoder().decode(ivB64);
            byte[] ciphertext = Base64.getDecoder().decode(ciphertextB64);

            KEM kem = KEM.getInstance("ML-KEM");
            KEM.Decapsulator decapsulator = kem.newDecapsulator(mlKemKeyPair.getPrivate());
            SecretKey sharedSecret = decapsulator.decapsulate(kemCiphertext, 0, 32, "AES");
            SecretKey aesKey = new SecretKeySpec(sharedSecret.getEncoded(), "AES");

            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            byte[] plainBytes = cipher.doFinal(ciphertext);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PQC ML-KEM decryption failed", e);
        }
    }

    public String sign(String message) {
        try {
            Signature sig = Signature.getInstance("ML-DSA");
            sig.initSign(mlDsaKeyPair.getPrivate());
            sig.update(message.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(sig.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PQC ML-DSA signing failed", e);
        }
    }

    public boolean verify(String message, String signatureB64) {
        if (signatureB64 == null) {
            return false;
        }
        try {
            Signature sig = Signature.getInstance("ML-DSA");
            sig.initVerify(mlDsaKeyPair.getPublic());
            sig.update(message.getBytes(StandardCharsets.UTF_8));
            return sig.verify(Base64.getDecoder().decode(signatureB64));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    public String getMlDsaPublicKeyBase64() {
        return Base64.getEncoder().encodeToString(mlDsaKeyPair.getPublic().getEncoded());
    }

    public String getMlKemPublicKeyBase64() {
        return Base64.getEncoder().encodeToString(mlKemKeyPair.getPublic().getEncoded());
    }
}
