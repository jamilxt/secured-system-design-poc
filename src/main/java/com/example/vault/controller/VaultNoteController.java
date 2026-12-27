package com.example.vault.controller;

import com.example.vault.dto.CreateNoteRequest;
import com.example.vault.dto.NoteResponse;
import com.example.vault.exception.ResourceNotFoundException;
import com.example.vault.exception.StepUpRequiredException;
import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import com.example.vault.security.IdempotencyService;
import com.example.vault.security.TotpService;
import com.example.vault.service.VaultNoteService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Fully authenticated, ownership-enforced, bounded, and Post-Quantum protected controller.
 * - Secrets are encrypted at rest with Java 25 native ML-KEM-768 + AES-256-GCM.
 * - Integrity is verified on every read with Java 25 native ML-DSA-65 signatures.
 * - High-risk bulk secret export requires fresh RFC 6238 TOTP step-up MFA.
 * - All list endpoints enforce strict pagination caps (CWE-770) to bound PQC CPU/memory usage.
 */
@RestController
@RequestMapping("/api")
@Validated
public class VaultNoteController {

    private static final Logger log = LoggerFactory.getLogger(VaultNoteController.class);

    public static final int DEFAULT_PAGE_SIZE = 20;
    public static final int MAX_PAGE_SIZE = 50;
    public static final int MAX_PAGE = 1_000_000; // keeps page * size inside an int, which JPA needs

    private final VaultNoteRepository repository;
    private final PqcCryptoService pqc;
    private final TotpService totpService;
    private final IdempotencyService idempotencyService;
    private final VaultNoteService notes;

    public VaultNoteController(
            VaultNoteRepository repository,
            PqcCryptoService pqc,
            TotpService totpService,
            IdempotencyService idempotencyService,
            VaultNoteService notes
    ) {
        this.repository = repository;
        this.pqc = pqc;
        this.totpService = totpService;
        this.idempotencyService = idempotencyService;
        this.notes = notes;
    }

    @GetMapping("/notes")
    public ResponseEntity<List<NoteResponse>> listMyNotes(
            @RequestParam(defaultValue = "0")
            @Min(value = 0, message = "page must be >= 0")
            @Max(value = MAX_PAGE, message = "page must not exceed 1000000") int page,
            @RequestParam(defaultValue = "20")
            @Min(value = 1, message = "size must be >= 1")
            @Max(value = MAX_PAGE_SIZE, message = "size must not exceed 50") int size,
            @AuthenticationPrincipal Jwt jwt
    ) {
        Pageable pageable = PageRequest.of(page, size, Sort.by(Sort.Direction.ASC, "id"));
        Page<VaultNote> slice = repository.findByOwner(jwt.getSubject(), pageable);
        return pagedResponse(slice);
    }

    @GetMapping("/notes/{id}")
    public NoteResponse getMyNote(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        VaultNote note = repository.findByIdAndOwner(id, jwt.getSubject())
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        return verifyAndDecrypt(note);
    }

    @PostMapping("/notes")
    public ResponseEntity<NoteResponse> create(
            @Valid @RequestBody CreateNoteRequest request,
            @RequestHeader(value = "Idempotency-Key", required = false) String idempotencyKey,
            @AuthenticationPrincipal Jwt jwt
    ) {
        if (idempotencyKey == null) {
            return ResponseEntity.status(HttpStatus.CREATED).body(persistEncryptedNote(request, jwt.getSubject()));
        }

        String canonicalPayload = request.title() + "\0" + request.secretContent();
        IdempotencyService.ExecutionResult<NoteResponse> result = idempotencyService.execute(
                jwt.getSubject(),
                idempotencyKey,
                canonicalPayload,
                () -> persistEncryptedNote(request, jwt.getSubject())
        );

        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.CREATED)
                .header("Idempotency-Key", idempotencyKey);
        if (result.replayed()) {
            builder.header("Idempotency-Replayed", "true");
        }
        return builder.body(result.body());
    }

    private NoteResponse persistEncryptedNote(CreateNoteRequest request, String owner) {
        VaultNote saved = notes.create(owner, request.title(), request.secretContent(), false);
        return NoteResponse.from(saved, request.secretContent());
    }

    @DeleteMapping("/notes/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        VaultNote note = repository.findByIdAndOwner(id, jwt.getSubject())
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        repository.delete(note);
    }

    /**
     * Sensitive operation: bulk-exporting all decrypted vault secrets requires fresh
     * RFC 6238 TOTP step-up authentication via the {@code X-Step-Up-Code} header.
     */
    @PostMapping("/notes/export")
    public List<NoteResponse> exportMyNotes(
            @RequestHeader(value = "X-Step-Up-Code", required = false) String stepUpCode,
            @AuthenticationPrincipal Jwt jwt
    ) {
        if (!totpService.verifyCode(jwt.getSubject(), stepUpCode)) {
            throw new StepUpRequiredException(
                    "Valid TOTP step-up authentication code required in X-Step-Up-Code header"
            );
        }
        Pageable bounded = PageRequest.of(0, MAX_PAGE_SIZE, Sort.by(Sort.Direction.ASC, "id"));
        return repository.findByOwner(jwt.getSubject(), bounded).stream()
                .map(this::toListEntry)
                .toList();
    }

    @GetMapping("/notes/search")
    public ResponseEntity<List<NoteResponse>> search(
            @RequestParam @Size(max = 100) String q,
            @RequestParam(defaultValue = "0")
            @Min(value = 0, message = "page must be >= 0")
            @Max(value = MAX_PAGE, message = "page must not exceed 1000000") int page,
            @RequestParam(defaultValue = "20")
            @Min(value = 1, message = "size must be >= 1")
            @Max(value = MAX_PAGE_SIZE, message = "size must not exceed 50") int size,
            @AuthenticationPrincipal Jwt jwt
    ) {
        Pageable pageable = PageRequest.of(page, size, Sort.by(Sort.Direction.ASC, "id"));
        Page<VaultNote> slice = repository.findByOwnerAndTitleContainingIgnoreCase(jwt.getSubject(), q, pageable);
        return pagedResponse(slice);
    }

    @GetMapping("/admin/notes")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<NoteResponse>> adminAuditAllNotes(
            @RequestParam(defaultValue = "0")
            @Min(value = 0, message = "page must be >= 0")
            @Max(value = MAX_PAGE, message = "page must not exceed 1000000") int page,
            @RequestParam(defaultValue = "20")
            @Min(value = 1, message = "size must be >= 1")
            @Max(value = MAX_PAGE_SIZE, message = "size must not exceed 50") int size
    ) {
        Pageable pageable = PageRequest.of(page, size, Sort.by(Sort.Direction.ASC, "id"));
        Page<VaultNote> slice = repository.findAll(pageable);
        return pagedResponse(slice);
    }

    private ResponseEntity<List<NoteResponse>> pagedResponse(Page<VaultNote> slice) {
        List<NoteResponse> items = slice.getContent().stream()
                .map(this::toListEntry)
                .toList();
        return ResponseEntity.ok()
                .header("X-Page", String.valueOf(slice.getNumber()))
                .header("X-Page-Size", String.valueOf(slice.getSize()))
                .header("X-Total-Count", String.valueOf(slice.getTotalElements()))
                .header("X-Total-Pages", String.valueOf(slice.getTotalPages()))
                .body(items);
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
