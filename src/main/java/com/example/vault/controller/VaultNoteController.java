package com.example.vault.controller;

import com.example.vault.dto.CreateNoteRequest;
import com.example.vault.dto.NoteResponse;
import com.example.vault.exception.ResourceNotFoundException;
import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import com.example.vault.service.VaultNoteService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Fully authenticated, ownership-enforced, and Post-Quantum protected controller (Commit 5).
 * - Secrets are encrypted at rest with Java 25 native ML-KEM-768 + AES-256-GCM.
 * - Integrity is verified on every read with Java 25 native ML-DSA-65 signatures.
 */
@RestController
@RequestMapping("/api")
public class VaultNoteController {

    private static final Logger log = LoggerFactory.getLogger(VaultNoteController.class);

    private final VaultNoteRepository repository;
    private final PqcCryptoService pqc;
    private final VaultNoteService notes;

    public VaultNoteController(VaultNoteRepository repository, PqcCryptoService pqc, VaultNoteService notes) {
        this.repository = repository;
        this.pqc = pqc;
        this.notes = notes;
    }

    @GetMapping("/notes")
    public List<NoteResponse> listMyNotes(@AuthenticationPrincipal Jwt jwt) {
        return repository.findByOwner(jwt.getSubject()).stream()
                .map(this::toListEntry)
                .toList();
    }

    @GetMapping("/notes/{id}")
    public NoteResponse getMyNote(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        VaultNote note = repository.findByIdAndOwner(id, jwt.getSubject())
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        return verifyAndDecrypt(note);
    }

    @PostMapping("/notes")
    @ResponseStatus(HttpStatus.CREATED)
    public NoteResponse create(@Valid @RequestBody CreateNoteRequest request, @AuthenticationPrincipal Jwt jwt) {
        VaultNote saved = notes.create(jwt.getSubject(), request.title(), request.secretContent(), false);
        return NoteResponse.from(saved, request.secretContent());
    }

    @DeleteMapping("/notes/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        VaultNote note = repository.findByIdAndOwner(id, jwt.getSubject())
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        repository.delete(note);
    }

    @GetMapping("/notes/search")
    public List<NoteResponse> search(@RequestParam @Size(max = 100) String q, @AuthenticationPrincipal Jwt jwt) {
        return repository.findByOwnerAndTitleContainingIgnoreCase(jwt.getSubject(), q).stream()
                .map(this::toListEntry)
                .toList();
    }

    @GetMapping("/admin/notes")
    @PreAuthorize("hasRole('ADMIN')")
    public List<NoteResponse> adminAuditAllNotes() {
        return repository.findAll().stream()
                .map(this::toListEntry)
                .toList();
    }

    /**
     * One tampered row must not hide every other note, so lists flag it instead of failing.
     */
    private NoteResponse toListEntry(VaultNote note) {
        if (!hasValidSignature(note)) {
            log.warn("PQC ML-DSA integrity verification failed for note id={}", note.getId());
            return NoteResponse.tampered(note);
        }
        return decrypt(note);
    }

    private boolean hasValidSignature(VaultNote note) {
        return pqc.verify(note.integrityPayload(), note.getPqcSignature());
    }

    private NoteResponse verifyAndDecrypt(VaultNote note) {
        if (!hasValidSignature(note)) {
            throw new IllegalStateException("PQC ML-DSA integrity verification failed for note id=" + note.getId());
        }
        return decrypt(note);
    }

    private NoteResponse decrypt(VaultNote note) {
        String plaintext = pqc.decrypt(note.getKemCiphertext(), note.getIv(), note.getSecretContent());
        return NoteResponse.from(note, plaintext);
    }
}
