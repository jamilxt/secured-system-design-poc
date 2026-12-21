package com.example.vault.controller;

import com.example.vault.pqc.PqcCryptoService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.web.bind.annotation.*;

/**
 * Exposes Post-Quantum public key metadata and signature verification helpers.
 */
@RestController
@RequestMapping("/api/pqc")
public class PqcController {

    private final PqcCryptoService pqc;

    public PqcController(PqcCryptoService pqc) {
        this.pqc = pqc;
    }

    public record PqcPublicKeysResponse(
            String kemAlgorithm,
            String dsaAlgorithm,
            String mlKemPublicKeyBase64,
            String mlDsaPublicKeyBase64
    ) {}

    public record VerifyRequest(@NotBlank String message, @NotBlank String signatureBase64) {}

    public record VerifyResponse(boolean valid, String algorithm) {}

    @GetMapping("/public-keys")
    public PqcPublicKeysResponse publicKeys() {
        return new PqcPublicKeysResponse(
                PqcCryptoService.KEM_ALGORITHM,
                PqcCryptoService.DSA_ALGORITHM,
                pqc.getMlKemPublicKeyBase64(),
                pqc.getMlDsaPublicKeyBase64()
        );
    }

    @PostMapping("/verify")
    public VerifyResponse verify(@Valid @RequestBody VerifyRequest request) {
        boolean valid = pqc.verify(request.message(), request.signatureBase64());
        return new VerifyResponse(valid, PqcCryptoService.DSA_ALGORITHM);
    }
}
