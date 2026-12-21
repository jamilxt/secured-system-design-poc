package com.example.vault.controller;

import com.example.vault.dto.CreateNoteRequest;
import com.example.vault.dto.NoteResponse;
import com.example.vault.exception.ResourceNotFoundException;
import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Fully authenticated, ownership-enforced, and Post-Quantum protected controller (Commit 5).
 * - Secrets are encrypted at rest with Java 25 native ML-KEM-768 + AES-256-GCM.
 * - Integrity is verified on every read with Java 25 native ML-DSA-65 signatures.
 */
@RestController
@RequestMapping("/api")
@Validated
public class VaultNoteController {

    private final VaultNoteRepository repository;
    private final PqcCryptoService pqc;

    public VaultNoteController(VaultNoteRepository repository, PqcCryptoService pqc) {
        this.repository = repository;
        this.pqc = pqc;
    }

    @GetMapping("/notes")
    public List<NoteResponse> listMyNotes(@AuthenticationPrincipal Jwt jwt) {
        return repository.findByOwner(jwt.getSubject()).stream()
                .map(this::verifyAndDecrypt)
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
        PqcCryptoService.EncryptedEnvelope env = pqc.encrypt(request.secretContent());
        VaultNote note = new VaultNote(
                jwt.getSubject(),
                request.title(),
                env.ciphertext(),
                env.kemCiphertext(),
                env.iv(),
                null,
                false
        );
        note.setPqcSignature(pqc.sign(note.integrityPayload()));
        VaultNote saved = repository.save(note);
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
                .map(this::verifyAndDecrypt)
                .toList();
    }

    @GetMapping("/admin/notes")
    @PreAuthorize("hasRole('ADMIN')")
    public List<NoteResponse> adminAuditAllNotes() {
        return repository.findAll().stream()
                .map(this::verifyAndDecrypt)
                .toList();
    }

    private NoteResponse verifyAndDecrypt(VaultNote note) {
        if (!pqc.verify(note.integrityPayload(), note.getPqcSignature())) {
            throw new IllegalStateException("PQC ML-DSA integrity verification failed for note id=" + note.getId());
        }
        String plaintext = pqc.decrypt(note.getKemCiphertext(), note.getIv(), note.getSecretContent());
        return NoteResponse.from(note, plaintext);
    }
}
