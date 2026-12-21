package com.example.vault.config;

import com.example.vault.model.VaultNote;
import com.example.vault.repository.VaultNoteRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DataSeeder {

    @Bean
    CommandLineRunner seedNotes(VaultNoteRepository repository) {
        return args -> {
            if (repository.count() == 0) {
                repository.save(new VaultNote("alice", "Alice API Key", "sk-live-alice-998877", false));
                repository.save(new VaultNote("bob", "Bob Recovery Codes", "RC-1122-3344-BOB", false));
                repository.save(new VaultNote("admin", "Master Root Key", "ROOT-MASTER-SECRET-0001", true));
            }
        };
    }
}
