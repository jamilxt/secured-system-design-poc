package com.example.vault.logging;

import ch.qos.logback.classic.pattern.ThrowableProxyConverter;
import ch.qos.logback.classic.spi.IThrowableProxy;

/**
 * Logback converter registered as {@code %sanitizedEx}. Exception messages often repeat user input,
 * so they get the same cleaning as log messages. The stack trace keeps its own line breaks.
 */
public class SanitizingThrowableConverter extends ThrowableProxyConverter {

    @Override
    protected String throwableProxyToString(IThrowableProxy throwable) {
        return cleanMessages(super.throwableProxyToString(throwable), throwable);
    }

    private static String cleanMessages(String trace, IThrowableProxy throwable) {
        String result = trace;
        for (IThrowableProxy t = throwable; t != null; t = t.isCyclic() ? null : t.getCause()) {
            if (t.getMessage() != null && !t.getMessage().isEmpty()) {
                result = result.replace(t.getMessage(), LogSanitizer.sanitize(t.getMessage()));
            }
            for (IThrowableProxy suppressed : t.getSuppressed()) {
                result = cleanMessages(result, suppressed);
            }
        }
        return result;
    }
}
