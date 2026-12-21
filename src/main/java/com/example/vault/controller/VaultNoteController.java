package com.example.vault.controller;

import com.example.vault.dto.CreateNoteRequest;
import com.example.vault.dto.NoteResponse;
import com.example.vault.exception.ResourceNotFoundException;
import com.example.vault.model.VaultNote;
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
 * Fully authenticated & ownership-enforced controller (Commit 4).
 * Prevents OWASP API1 (Broken Object Level Authorization / IDOR):
 * Every read, search, create, and delete is strictly scoped to jwt.getSubject().
 */
@RestController
@RequestMapping("/api")
@Validated
public class VaultNoteController {

    private final VaultNoteRepository repository;

    public VaultNoteController(VaultNoteRepository repository) {
        this.repository = repository;
    }

    @GetMapping("/notes")
    public List<NoteResponse> listMyNotes(@AuthenticationPrincipal Jwt jwt) {
        return repository.findByOwner(jwt.getSubject()).stream()
                .map(NoteResponse::from)
                .toList();
    }

    @GetMapping("/notes/{id}")
    public NoteResponse getMyNote(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        // Returning 404 (instead of 403) for another user's ID avoids leaking whether the ID exists
        VaultNote note = repository.findByIdAndOwner(id, jwt.getSubject())
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        return NoteResponse.from(note);
    }

    @PostMapping("/notes")
    @ResponseStatus(HttpStatus.CREATED)
    public NoteResponse create(@Valid @RequestBody CreateNoteRequest request, @AuthenticationPrincipal Jwt jwt) {
        VaultNote saved = repository.save(new VaultNote(jwt.getSubject(), request.title(), request.secretContent(), false));
        return NoteResponse.from(saved);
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
                .map(NoteResponse::from)
                .toList();
    }

    @GetMapping("/admin/notes")
    @PreAuthorize("hasRole('ADMIN')")
    public List<NoteResponse> adminAuditAllNotes() {
        return repository.findAll().stream()
                .map(NoteResponse::from)
                .toList();
    }
}
