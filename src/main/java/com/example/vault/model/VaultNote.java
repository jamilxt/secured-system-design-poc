package com.example.vault.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "vault_notes")
public class VaultNote {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String owner;

    private String title;

    @Column(length = 4000)
    private String secretContent;

    private boolean adminOnly;

    private Instant createdAt = Instant.now();

    public VaultNote() {
    }

    public VaultNote(String owner, String title, String secretContent, boolean adminOnly) {
        this.owner = owner;
        this.title = title;
        this.secretContent = secretContent;
        this.adminOnly = adminOnly;
        this.createdAt = Instant.now();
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
