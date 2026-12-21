package com.example.vault.security;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Abstraction over DNS resolution used by {@link SsrfSafeUrlValidator} so outbound IP checks
 * are easy to test deterministically without live network calls.
 */
@FunctionalInterface
public interface DnsResolver {
    InetAddress[] resolve(String host) throws UnknownHostException;
}
