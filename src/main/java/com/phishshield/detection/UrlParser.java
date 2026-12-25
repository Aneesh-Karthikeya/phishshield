package com.phishshield.detection;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Splits a URL into its parts WITHOUT ever connecting to it.
 *
 * A hand-written parser is used instead of java.net.URI because phishing
 * links are often deliberately malformed (unicode characters, '@' tricks,
 * missing protocol) and java.net.URI rejects many of them.
 */
public final class UrlParser {

    /** http/https, also tolerating sloppy slashes such as "http:/x" or "http:\\x". */
    private static final Pattern HTTP_SCHEME = Pattern.compile("^(https?):[/\\\\]*", Pattern.CASE_INSENSITIVE);

    /** Any other scheme followed by "//", e.g. ftp://, upi://, hxxp://. */
    private static final Pattern SCHEME_WITH_AUTHORITY = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.\\-]*):[/\\\\]{2,3}");

    /** Schemes that have no host part. */
    private static final Pattern OPAQUE_SCHEME = Pattern.compile(
            "^(javascript|data|vbscript|mailto|tel|sms|intent|blob|about):", Pattern.CASE_INSENSITIVE);

    private static final Pattern DIGITS = Pattern.compile("\\d{1,5}");

    private UrlParser() {
    }

    public static ParsedUrl parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Please enter a URL.");
        }
        String s = refang(unwrap(raw.strip()));
        if (s.isEmpty()) {
            throw new IllegalArgumentException("Please enter a URL.");
        }

        String scheme;
        boolean schemeProvided = true;
        String rest;

        Matcher m = HTTP_SCHEME.matcher(s);
        if (m.find()) {
            scheme = m.group(1).toLowerCase(Locale.ROOT);
            rest = s.substring(m.end());
        } else if ((m = SCHEME_WITH_AUTHORITY.matcher(s)).find()) {
            scheme = m.group(1).toLowerCase(Locale.ROOT);
            rest = s.substring(m.end());
            if (scheme.equals("file")) {
                return new ParsedUrl(s, scheme, true, true, null, "", -1, false, rest, "", "");
            }
        } else if ((m = OPAQUE_SCHEME.matcher(s)).find()) {
            scheme = m.group(1).toLowerCase(Locale.ROOT);
            return new ParsedUrl(s, scheme, true, true, null, "", -1, false, s.substring(m.end()), "", "");
        } else if (s.startsWith("//")) {
            scheme = "http";
            schemeProvided = false;
            rest = s.substring(2);
        } else {
            scheme = "http";
            schemeProvided = false;
            rest = s;
        }

        // ---- authority = [userinfo@]host[:port] -------------------------
        int end = indexOfAny(rest, "/?#\\");
        String authority = end < 0 ? rest : rest.substring(0, end);
        String remainder = end < 0 ? "" : rest.substring(end);

        String userInfo = null;
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            userInfo = authority.substring(0, at);
            authority = authority.substring(at + 1);
        }

        String host;
        String portText = null;
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close < 0) {
                throw new IllegalArgumentException("The IPv6 address in this URL is missing its closing ']'.");
            }
            host = authority.substring(1, close);
            String after = authority.substring(close + 1);
            if (after.startsWith(":")) {
                portText = after.substring(1);
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                host = authority.substring(0, colon);
                portText = authority.substring(colon + 1);
            } else {
                host = authority;
            }
        }

        int port = -1;
        boolean invalidPort = false;
        if (portText != null && !portText.isEmpty()) {
            if (DIGITS.matcher(portText).matches() && Integer.parseInt(portText) <= 65535) {
                port = Integer.parseInt(portText);
            } else {
                invalidPort = true;
            }
        }

        host = host.strip().toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty()) {
            throw new IllegalArgumentException("Could not find a domain name in this URL.");
        }
        if (host.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("The domain name contains spaces, so this is not a valid web address.");
        }

        // ---- path ? query # fragment --------------------------------------
        String path = remainder;
        String query = "";
        String fragment = "";
        int hash = path.indexOf('#');
        if (hash >= 0) {
            fragment = path.substring(hash + 1);
            path = path.substring(0, hash);
        }
        int question = path.indexOf('?');
        if (question >= 0) {
            query = path.substring(question + 1);
            path = path.substring(0, question);
        }
        path = path.replace('\\', '/');

        return new ParsedUrl(s, scheme, schemeProvided, false, userInfo, host, port, invalidPort, path, query, fragment);
    }

    /** Removes quotes or angle brackets that often surround pasted links. */
    private static String unwrap(String s) {
        String result = s;
        boolean changed = true;
        while (changed && result.length() >= 2) {
            changed = false;
            char first = result.charAt(0);
            char last = result.charAt(result.length() - 1);
            if ((first == '<' && last == '>') || (first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                result = result.substring(1, result.length() - 1).strip();
                changed = true;
            }
        }
        return result;
    }

    /** Turns "defanged" links used in security reports back into normal form: hxxp://evil[.]com */
    private static String refang(String s) {
        String result = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":");
        if (result.regionMatches(true, 0, "hxxp", 0, 4)) {
            result = "http" + result.substring(4);
        }
        return result;
    }

    private static int indexOfAny(String text, String chars) {
        for (int i = 0; i < text.length(); i++) {
            if (chars.indexOf(text.charAt(i)) >= 0) {
                return i;
            }
        }
        return -1;
    }
}
