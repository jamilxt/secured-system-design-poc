package com.example.vault.controller;

import com.example.vault.exception.ResourceNotFoundException;
import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

/**
 * Exposes Post-Quantum public key metadata, signature verification, and owner-scoped
 * encrypted-at-rest inspection for the Security Lab X-Ray visualizer.
 */
@RestController
@RequestMapping("/api/pqc")
public class PqcController {

    private final PqcCryptoService pqc;
    private final VaultNoteRepository repository;

    public PqcController(PqcCryptoService pqc, VaultNoteRepository repository) {
        this.pqc = pqc;
        this.repository = repository;
    }

    public record PqcPublicKeysResponse(
            String kemAlgorithm,
            String dsaAlgorithm,
            String mlKemPublicKeyBase64,
            String mlDsaPublicKeyBase64
    ) {}

    public record VerifyRequest(@NotBlank String message, @NotBlank String signatureBase64) {}

    public record VerifyResponse(boolean valid, String algorithm) {}

    public record PqcInspectResponse(
            Long id,
            String owner,
            String title,
            String kemAlgorithm,
            String dsaAlgorithm,
            String dbKemCiphertext,
            String dbIv,
            String dbEncryptedSecret,
            String dbPqcSignature,
            String integrityPayload
    ) {}

    @GetMapping("/public-keys")
    public PqcPublicKeysResponse publicKeys() {
        return new PqcPublicKeysResponse(
                PqcCryptoService.KEM_ALGORITHM,
                PqcCryptoService.DSA_ALGORITHM,
                pqc.getMlKemPublicKeyBase64(),
                pqc.getMlDsaPublicKeyBase64()
        );
    }

    @GetMapping("/inspect/{id}")
    public PqcInspectResponse inspectEncryptedRow(
            @PathVariable Long id,
            @AuthenticationPrincipal Jwt jwt,
            Authentication authentication
    ) {
        boolean admin = authentication.getAuthorities().stream()
                .anyMatch(authority -> "ROLE_ADMIN".equals(authority.getAuthority()));
        VaultNote note = (admin
                ? repository.findById(id)
                : repository.findByIdAndOwner(id, jwt.getSubject()))
                .orElseThrow(() -> new ResourceNotFoundException("Note not found"));
        return new PqcInspectResponse(
                note.getId(),
                note.getOwner(),
                note.getTitle(),
                PqcCryptoService.KEM_ALGORITHM,
                PqcCryptoService.DSA_ALGORITHM,
                note.getKemCiphertext(),
                note.getIv(),
                note.getSecretContent(),
                note.getPqcSignature(),
                note.integrityPayload()
        );
    }

    @PostMapping("/verify")
    public VerifyResponse verify(@Valid @RequestBody VerifyRequest request) {
        boolean valid = pqc.verify(request.message(), request.signatureBase64());
        return new VerifyResponse(valid, PqcCryptoService.DSA_ALGORITHM);
    }
}
