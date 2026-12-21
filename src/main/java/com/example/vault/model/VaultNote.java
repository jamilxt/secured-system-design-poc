package com.example.vault.model;

import jakarta.persistence.*;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Secrets are stored encrypted at rest using ML-KEM-768 + AES-256-GCM
 * and authenticated with an ML-DSA-65 post-quantum digital signature.
 */
@Entity
@Table(name = "vault_notes")
public class VaultNote {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String owner;

    private String title;

    // 2000 chars * 3 UTF-8 bytes + 16-byte GCM tag = 6016 bytes -> 8024 Base64 chars
    @Column(length = 8192)
    private String secretContent;

    @Column(length = 4000)
    private String kemCiphertext;

    @Column(length = 64)
    private String iv;

    @Column(length = 8000)
    private String pqcSignature;

    private boolean adminOnly;

    private Instant createdAt;

    public VaultNote() {
    }

    public VaultNote(
            String owner,
            String title,
            String encryptedSecretContent,
            String kemCiphertext,
            String iv,
            String pqcSignature,
            boolean adminOnly
    ) {
        this.owner = owner;
        this.title = title;
        this.secretContent = encryptedSecretContent;
        this.kemCiphertext = kemCiphertext;
        this.iv = iv;
        this.pqcSignature = pqcSignature;
        this.adminOnly = adminOnly;
        // Database timestamps keep microseconds; truncate so the signed value survives a round trip
        this.createdAt = Instant.now().truncatedTo(ChronoUnit.MICROS);
    }

    /**
     * Canonical form of every persisted column except the signature itself.
     * Add new columns here, otherwise they can be changed in the database without detection.
     */
    public String integrityPayload() {
        return id + "|" + owner + "|" + title + "|" + adminOnly + "|" + createdAt
                + "|" + kemCiphertext + "|" + iv + "|" + secretContent;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getOwner() {
        return owner;
    }

    public void setOwner(String owner) {
        this.owner = owner;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getSecretContent() {
        return secretContent;
    }

    public void setSecretContent(String secretContent) {
        this.secretContent = secretContent;
    }

    public String getKemCiphertext() {
        return kemCiphertext;
    }

    public void setKemCiphertext(String kemCiphertext) {
        this.kemCiphertext = kemCiphertext;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getPqcSignature() {
        return pqcSignature;
    }

    public void setPqcSignature(String pqcSignature) {
        this.pqcSignature = pqcSignature;
    }

    public boolean isAdminOnly() {
        return adminOnly;
    }

    public void setAdminOnly(boolean adminOnly) {
        this.adminOnly = adminOnly;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
