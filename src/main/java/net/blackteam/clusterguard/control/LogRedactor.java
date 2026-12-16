package net.blackteam.clusterguard.control;

import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

public final class LogRedactor {
    public static final int MAX_EXCERPT_CHARACTERS = 2048;

    public record Redacted(String text, boolean redacted, boolean truncated) {}
    public enum Rejection { PRIVATE_KEY, URL_USERINFO, OPAQUE, EMPTY }
    public record Result(Redacted value, Rejection rejection, int maskedOpaqueSpans) {}

    private static final Pattern ANSI = Pattern.compile("\\u001B\\[[;\\d]*[ -/]*[@-~]");
    private static final Pattern AUTH = Pattern.compile(
            "(?i)(\\bauthorization\\s*[:=]\\s*)(?:bearer|basic)\\s+[^\\s,;\"']+");
    private static final Pattern SECRET_ASSIGNMENT = Pattern.compile(
            "(?i)(\\b(?:password|passwd|secret|secret[_-]?key|token|api[_-]?(?:key|token)|client[_-]?secret|access[_-]?(?:key|token)|refresh[_-]?token|session[_-]?key|username|user|email|phone|address)\\b\\s*[:=]\\s*)(?:\"[^\"]*\"|'[^']*'|[^\\s,;}]+)");
    private static final Pattern JWT = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b");
    private static final Pattern EMAIL = Pattern.compile(
            "(?i)\\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\\.[A-Z]{2,63}\\b");
    private static final Pattern IPV4 = Pattern.compile(
            "\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b");
    private static final Pattern IPV6 = Pattern.compile(
            "(?i)(?<![0-9a-f])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f])");
    private static final Pattern USERINFO = Pattern.compile("(?i)https?://[^\\s/@]+@");
    private static final Pattern PRIVATE_KEY = Pattern.compile("(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----");
    private static final Pattern PHONE = Pattern.compile("(?<![\\w])\\+?\\d[\\d ()-]{7,}\\d(?![\\w])");
    private static final Pattern OPAQUE = Pattern.compile(
            "(?<![A-Za-z0-9._-])[A-Za-z0-9_+/=-]{28,}(?![A-Za-z0-9._-])");
    private static final Pattern COMMENTARY_OPAQUE = Pattern.compile("[A-Za-z0-9_+/=.-]{28,}");
    private static final Pattern UTC_TIMESTAMP = Pattern.compile(
            "(?<![A-Za-z0-9])\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,3})?Z(?![A-Za-z0-9])");

    private LogRedactor() {}

    public static Optional<Redacted> redact(String raw, List<String> knownSensitiveValues) {
        return redact(raw, knownSensitiveValues, MAX_EXCERPT_CHARACTERS);
    }

    public static Optional<Redacted> redact(String raw, List<String> knownSensitiveValues, int maxCharacters) {
        return Optional.ofNullable(filter(raw, knownSensitiveValues, maxCharacters, false).value());
    }

    public static Result redactCommentary(String raw, List<String> knownSensitiveValues, int maxCharacters) {
        return filter(raw, knownSensitiveValues, maxCharacters, true);
    }

    private static Result filter(String raw, List<String> knownSensitiveValues, int maxCharacters,
                                 boolean maskOpaque) {
        String text = ANSI.matcher(raw).replaceAll("");
        if (PRIVATE_KEY.matcher(text).find()) return new Result(null, Rejection.PRIVATE_KEY, 0);
        if (USERINFO.matcher(text).find()) return new Result(null, Rejection.URL_USERINFO, 0);
        int maskedOpaqueSpans = 0;
        if (maskOpaque) {
            var matches = COMMENTARY_OPAQUE.matcher(text);
            while (matches.find()) maskedOpaqueSpans++;
            text = matches.replaceAll("[REDACTED_OPAQUE]");
        }
        for (String secret : knownSensitiveValues) {
            if (secret != null && !secret.isEmpty()) text = text.replace(secret, "[REDACTED]");
        }
        text = AUTH.matcher(text).replaceAll("$1[REDACTED]");
        text = SECRET_ASSIGNMENT.matcher(text).replaceAll("$1[REDACTED]");
        text = JWT.matcher(text).replaceAll("[REDACTED_TOKEN]");
        text = EMAIL.matcher(text).replaceAll("[REDACTED_EMAIL]");
        text = redactPii(text, IPV4, "[REDACTED_IP]", maskOpaque);
        text = redactPii(text, IPV6, "[REDACTED_IP]", maskOpaque);
        text = redactPii(text, PHONE, "[REDACTED_PHONE]", maskOpaque);
        if (maskOpaque) {
            text = text.replace("\r\n", "\n").replace('\r', '\n')
                    .replaceAll("[\\p{Cntrl}&&[^\\t\\n]]", " ").replaceAll("[\\t ]+", " ").trim();
        } else {
            text = text.replaceAll("[\\p{Cntrl}&&[^\\t]]", " ").replaceAll("\\s+", " ").trim();
        }
        if (!maskOpaque && OPAQUE.matcher(text).find()) {
            return new Result(null, Rejection.OPAQUE, 0);
        }
        if (text.isEmpty()) return new Result(null, Rejection.EMPTY, maskedOpaqueSpans);
        boolean truncated = text.length() > maxCharacters;
        if (truncated) text = text.substring(0, maxCharacters);
        return new Result(new Redacted(text, !text.equals(raw), truncated), null, maskedOpaqueSpans);
    }

    private static String redactPii(String text, Pattern pattern, String replacement, boolean preserveTimestamps) {
        var timestamps = new ArrayList<int[]>();
        if (preserveTimestamps) {
            var matches = UTC_TIMESTAMP.matcher(text);
            while (matches.find()) {
                try {
                    LocalDate.parse(matches.group().substring(0, 10));
                    Instant.parse(matches.group());
                    timestamps.add(new int[] {matches.start(), matches.end()});
                } catch (DateTimeParseException ignored) {
                    // Invalid timestamp-like text remains subject to PII filtering.
                }
            }
        }
        var matches = pattern.matcher(text);
        var result = new StringBuilder();
        int position = 0;
        int timestampIndex = 0;
        while (matches.find()) {
            while (timestampIndex < timestamps.size() && timestamps.get(timestampIndex)[1] <= matches.start())
                timestampIndex++;
            boolean withinTimestamp = timestampIndex < timestamps.size()
                    && matches.start() >= timestamps.get(timestampIndex)[0]
                    && matches.end() <= timestamps.get(timestampIndex)[1];
            if (!withinTimestamp) {
                result.append(text, position, matches.start()).append(replacement);
                position = matches.end();
            }
        }
        return result.append(text, position, text.length()).toString();
    }
}
