package com.example.vault.config;

import com.example.vault.repository.VaultNoteRepository;
import com.example.vault.service.VaultNoteService;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DataSeeder {

    @Bean
    CommandLineRunner seedNotes(VaultNoteRepository repository, VaultNoteService notes) {
        return args -> {
            if (repository.count() == 0) {
                notes.create("alice", "Alice API Key", "sk-live-alice-998877", false);
                notes.create("bob", "Bob Recovery Codes", "RC-1122-3344-BOB", false);
                notes.create("admin", "Master Root Key", "ROOT-MASTER-SECRET-0001", true);
            }
        };
    }
}
