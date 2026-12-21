package com.example.vault.config;

import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DataSeeder {

    @Bean
    CommandLineRunner seedNotes(VaultNoteRepository repository, PqcCryptoService pqc) {
        return args -> {
            if (repository.count() == 0) {
                repository.save(buildEncryptedNote(pqc, "alice", "Alice API Key", "sk-live-alice-998877", false));
                repository.save(buildEncryptedNote(pqc, "bob", "Bob Recovery Codes", "RC-1122-3344-BOB", false));
                repository.save(buildEncryptedNote(pqc, "admin", "Master Root Key", "ROOT-MASTER-SECRET-0001", true));
            }
        };
    }

    private VaultNote buildEncryptedNote(
            PqcCryptoService pqc,
            String owner,
            String title,
            String plaintextSecret,
            boolean adminOnly
    ) {
        PqcCryptoService.EncryptedEnvelope env = pqc.encrypt(plaintextSecret);
        VaultNote note = new VaultNote(owner, title, env.ciphertext(), env.kemCiphertext(), env.iv(), null, adminOnly);
        note.setPqcSignature(pqc.sign(note.integrityPayload()));
        return note;
    }
}
