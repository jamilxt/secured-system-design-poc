package com.example.vault.controller;

import com.example.vault.model.VaultNote;
import com.example.vault.repository.VaultNoteRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * INTENTIONALLY VULNERABLE CONTROLLER (Commit 1 Baseline).
 * Demonstrates:
 *  1. No authentication or authorization (anyone can read/delete any note - BOLA/IDOR)
 *  2. SQL Injection via string concatenation in /search
 *  3. Mass Assignment (binding directly to JPA @Entity, allowing owner/adminOnly tampering)
 *  4. No input validation
 *  5. Raw exceptions leaking internal details
 */
@RestController
@RequestMapping("/api/notes")
public class VaultNoteController {

    private final VaultNoteRepository repository;
    private final JdbcTemplate jdbcTemplate;

    public VaultNoteController(VaultNoteRepository repository, JdbcTemplate jdbcTemplate) {
        this.repository = repository;
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping
    public List<VaultNote> listAll() {
        return repository.findAll();
    }

    @GetMapping("/{id}")
    public VaultNote getById(@PathVariable Long id) {
        return repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("VaultNote not found in DB table vault_notes for id=" + id));
    }

    @PostMapping
    public VaultNote create(@RequestBody VaultNote note) {
        // VULNERABLE: Mass assignment - attacker can set id, owner, adminOnly, createdAt directly
        return repository.save(note);
    }

    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        // VULNERABLE: No auth/ownership check
        repository.deleteById(id);
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String q) {
        // VULNERABLE: Classic SQL Injection via string concatenation!
        String sql = "SELECT id, owner, title, secret_content, admin_only FROM vault_notes WHERE title LIKE '%" + q + "%'";
        return jdbcTemplate.queryForList(sql);
    }
}
