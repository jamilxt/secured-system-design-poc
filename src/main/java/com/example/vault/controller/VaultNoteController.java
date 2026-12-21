package com.example.vault.controller;

import com.example.vault.dto.CreateNoteRequest;
import com.example.vault.dto.NoteResponse;
import com.example.vault.exception.ResourceNotFoundException;
import com.example.vault.model.VaultNote;
import com.example.vault.repository.VaultNoteRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * API-layer hardened controller (Commit 3):
 *  - SQL Injection fixed via parameterized Spring Data JPA query
 *  - Mass Assignment fixed via dedicated CreateNoteRequest / NoteResponse DTOs
 *  - Strict Bean Validation enforced on inputs
 *  - Safe RFC 7807 error responses (no internal DB/stack leakage)
 *
 * NOTE: Authentication & BOLA/IDOR ownership enforcement are added in Commit 4.
 */
@RestController
@RequestMapping("/api/notes")
@Validated
public class VaultNoteController {

    private final VaultNoteRepository repository;

    public VaultNoteController(VaultNoteRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public List<NoteResponse> listAll() {
        return repository.findAll().stream()
                .map(NoteResponse::from)
                .toList();
    }

    @GetMapping("/{id}")
    public NoteResponse getById(@PathVariable Long id) {
        VaultNote note = repository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        return NoteResponse.from(note);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public NoteResponse create(@Valid @RequestBody CreateNoteRequest request) {
        // Owner will be derived from the authenticated principal in Commit 4;
        // adminOnly is ALWAYS false for regular creation (no mass assignment).
        VaultNote saved = repository.save(new VaultNote("anonymous", request.title(), request.secretContent(), false));
        return NoteResponse.from(saved);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id) {
        if (!repository.existsById(id)) {
            throw new ResourceNotFoundException("Note not found");
        }
        repository.deleteById(id);
    }

    @GetMapping("/search")
    public List<NoteResponse> search(@RequestParam @Size(max = 100) String q) {
        return repository.findByTitleContainingIgnoreCase(q).stream()
                .map(NoteResponse::from)
                .toList();
    }
}
