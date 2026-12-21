package com.example.vault.logging;

import ch.qos.logback.classic.pattern.ClassicConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

/**
 * Logback pattern converter registered as {@code %sanitizedMsg} in {@code logback-spring.xml}.
 * Automatically scrubs secrets and CRLF log injection from every log line emitted by the app.
 */
public class SanitizingMessageConverter extends ClassicConverter {

    @Override
    public String convert(ILoggingEvent event) {
        return LogSanitizer.sanitize(event.getFormattedMessage());
    }
}
