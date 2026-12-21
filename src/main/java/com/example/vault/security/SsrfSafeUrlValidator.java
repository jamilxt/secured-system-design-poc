package com.example.vault.security;

import com.example.vault.exception.SsrfBlockedException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Hardened outbound URL validator defending against Server-Side Request Forgery (OWASP API7).
 *
 * <p>Defense layers enforced in order:
 * <ol>
 *   <li><b>HTTPS-only scheme:</b> Blocks {@code http://}, {@code file://}, {@code gopher://}, etc.</li>
 *   <li><b>No embedded credentials:</b> Rejects {@code https://user:pass@host} parser-confusion tricks.</li>
 *   <li><b>Strict port restriction:</b> Allows only standard HTTPS port 443.</li>
 *   <li><b>Explicit host allowlist:</b> Only pre-approved partner hostnames are accepted.</li>
 *   <li><b>Post-DNS IP validation:</b> Resolves all A/AAAA records and blocks loopback, RFC 1918
 *       private networks, CGNAT, link-local / cloud metadata ({@code 169.254.169.254}), multicast,
 *       and IPv6 ULA ({@code fc00::/7})—stopping DNS rebinding to internal infrastructure.</li>
 *   <li><b>No automatic redirects:</b> Paired with {@link #createHardenedHttpClient()} using
 *       {@link HttpClient.Redirect#NEVER} so an allowlisted host cannot 302-redirect internally.</li>
 * </ol>
 */
@Service
public class SsrfSafeUrlValidator {

    private final Set<String> allowedHosts;
    private final DnsResolver dnsResolver;

    @Autowired
    public SsrfSafeUrlValidator(
            @Value("${vault.ssrf.allowed-hosts:hooks.example.com,audit.example.com}") List<String> allowedHosts,
            @Autowired(required = false) DnsResolver dnsResolver
    ) {
        this.allowedHosts = allowedHosts.stream()
                .map(h -> h.trim().toLowerCase(Locale.ROOT))
                .filter(h -> !h.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        this.dnsResolver = (dnsResolver != null) ? dnsResolver : InetAddress::getAllByName;
    }

    public record ValidatedTarget(URI uri, String host, List<String> resolvedAddresses) {}

    /**
     * Validates an outbound URL against all SSRF defense layers and returns its resolved public IPs.
     */
    public ValidatedTarget validate(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new SsrfBlockedException("Target URL must not be blank");
        }

        URI uri;
        try {
            uri = new URI(rawUrl.trim());
        } catch (URISyntaxException ex) {
            throw new SsrfBlockedException("Malformed target URL");
        }

        // 1. HTTPS only
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new SsrfBlockedException("Only https:// outbound URLs are permitted");
        }

        // 2. Reject embedded userinfo (prevents URL parser confusion like https://allowed@127.0.0.1)
        if (uri.getRawUserInfo() != null) {
            throw new SsrfBlockedException("Credentials in outbound URLs are not permitted");
        }

        // 3. Reject non-standard ports
        int port = uri.getPort();
        if (port != -1 && port != 443) {
            throw new SsrfBlockedException("Only standard HTTPS port 443 is permitted");
        }

        // 4. Require non-empty host
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SsrfBlockedException("Target URL must contain a valid hostname");
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);

        // 5. Reject raw IP literals or non-allowlisted hosts
        if (!allowedHosts.contains(normalizedHost)) {
            throw new SsrfBlockedException("Target host is not in the outbound allowlist");
        }

        // 6. Resolve DNS and verify EVERY returned IP is globally routable (blocks DNS rebinding)
        InetAddress[] addresses;
        try {
            addresses = dnsResolver.resolve(normalizedHost);
        } catch (UnknownHostException ex) {
            throw new SsrfBlockedException("Target host could not be resolved");
        }

        if (addresses == null || addresses.length == 0) {
            throw new SsrfBlockedException("Target host resolved to no addresses");
        }

        for (InetAddress address : addresses) {
            if (isBlockedAddress(address)) {
                throw new SsrfBlockedException("Target host resolves to a restricted internal or metadata IP range");
            }
        }

        List<String> resolved = Arrays.stream(addresses)
                .map(InetAddress::getHostAddress)
                .toList();
        return new ValidatedTarget(uri.normalize(), normalizedHost, resolved);
    }

    /**
     * Returns {@code true} if the IP belongs to any loopback, private, link-local, metadata,
     * CGNAT, multicast, unspecified, or IPv6 ULA range.
     */
    public static boolean isBlockedAddress(InetAddress address) {
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }

        byte[] bytes = address.getAddress();
        if (address instanceof Inet4Address && bytes.length == 4) {
            return isBlockedIpv4(bytes);
        }
        if (address instanceof Inet6Address && bytes.length == 16) {
            // IPv6 Unique Local Address (fc00::/7 -> fc00:: to fdff::)
            int firstByte = bytes[0] & 0xFF;
            if ((firstByte & 0xFE) == 0xFC) {
                return true;
            }
            // IPv6 link-local (fe80::/10)
            int secondByte = bytes[1] & 0xFF;
            if (firstByte == 0xFE && (secondByte & 0xC0) == 0x80) {
                return true;
            }
            // IPv4-mapped IPv6 (::ffff:0:0/96)
            if (isIpv4MappedIpv6(bytes)) {
                byte[] v4 = Arrays.copyOfRange(bytes, 12, 16);
                return isBlockedIpv4(v4);
            }
        }
        return false;
    }

    private static boolean isBlockedIpv4(byte[] b) {
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        return b0 == 0                                      // 0.0.0.0/8 (current network)
                || b0 == 10                                 // 10.0.0.0/8 (RFC 1918)
                || (b0 == 100 && (b1 >= 64 && b1 <= 127))   // 100.64.0.0/10 (Carrier-Grade NAT)
                || b0 == 127                                // 127.0.0.0/8 (loopback)
                || (b0 == 169 && b1 == 254)                 // 169.254.0.0/16 (link-local & cloud metadata)
                || (b0 == 172 && (b1 >= 16 && b1 <= 31))    // 172.16.0.0/12 (RFC 1918)
                || (b0 == 192 && b1 == 168)                 // 192.168.0.0/16 (RFC 1918)
                || b0 >= 224;                               // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    }

    private static boolean isIpv4MappedIpv6(byte[] b) {
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) return false;
        }
        return (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF;
    }

    /**
     * Builds an outbound {@link HttpClient} that never follows HTTP redirects (prevents 302 bypasses
     * to {@code http://169.254.169.254/}) and enforces a tight connection timeout.
     */
    public static HttpClient createHardenedHttpClient() {
        return HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(3))
                .build();
    }
}
