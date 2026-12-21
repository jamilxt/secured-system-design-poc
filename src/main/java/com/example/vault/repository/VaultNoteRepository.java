package com.example.vault.repository;

import com.example.vault.model.VaultNote;
import org.springframework.data.jpa.repository.JpaRepository;

public interface VaultNoteRepository extends JpaRepository<VaultNote, Long> {
}
