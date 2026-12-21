package com.example.vault.repository;

import com.example.vault.model.VaultNote;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface VaultNoteRepository extends JpaRepository<VaultNote, Long> {

    List<VaultNote> findByOwner(String owner);

    // Bounded pagination prevents OWASP API4 CPU/memory exhaustion during PQC decryption & verification
    Page<VaultNote> findByOwner(String owner, Pageable pageable);

    Optional<VaultNote> findByIdAndOwner(Long id, String owner);

    // Parameterized + owner-scoped query: prevents both SQL Injection and BOLA/IDOR
    List<VaultNote> findByOwnerAndTitleContainingIgnoreCase(String owner, String title);

    Page<VaultNote> findByOwnerAndTitleContainingIgnoreCase(String owner, String title, Pageable pageable);
}
