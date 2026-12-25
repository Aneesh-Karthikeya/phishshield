package com.phishshield.detection;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

/** Small helpers for working with host names. */
public final class DomainUtils {

    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final Pattern DECIMAL_IP = Pattern.compile("^\\d{8,10}$");
    private static final Pattern NUMERIC_PART = Pattern.compile("^(0x[0-9a-f]+|\\d+)$");

    private DomainUtils() {
    }

    public static boolean isIpv4(String host) {
        var m = IPV4.matcher(host);
        if (!m.matches()) {
            return false;
        }
        for (int i = 1; i <= 4; i++) {
            if (Integer.parseInt(m.group(i)) > 255) {
                return false;
            }
        }
        return true;
    }

    public static boolean isIpv6(String host) {
        return host.contains(":");
    }

    /**
     * Detects IP addresses written in disguised forms that browsers still accept,
     * e.g. http://3232235777 (decimal) or http://0xC0.0xA8.1.1 (hexadecimal).
     */
    public static boolean isObfuscatedIp(String host) {
        if (isIpv4(host)) {
            return false;
        }
        if (DECIMAL_IP.matcher(host).matches()) {
            return true;
        }
        String[] parts = host.split("\\.");
        if (parts.length < 1 || parts.length > 4) {
            return false;
        }
        boolean hasHex = false;
        for (String part : parts) {
            if (!NUMERIC_PART.matcher(part).matches()) {
                return false;
            }
            if (part.startsWith("0x")) {
                hasHex = true;
            }
        }
        return hasHex || parts.length < 4 || host.matches(".*(^|\\.)0\\d+.*");
    }

    public static boolean isIpAddress(String host) {
        return isIpv4(host) || isIpv6(host) || isObfuscatedIp(host);
    }

    public static List<String> labels(String host) {
        return Arrays.asList(host.split("\\."));
    }

    /** Last label, e.g. "com" for www.example.com. */
    public static String tld(String host) {
        int dot = host.lastIndexOf('.');
        return dot < 0 ? host : host.substring(dot + 1);
    }

    /**
     * The part of the host that someone actually registered:
     * login.secure.example.com -> example.com, mail.example.co.in -> example.co.in.
     * (A simplified version of the Public Suffix List.)
     */
    public static String registeredDomain(String host) {
        if (isIpAddress(host)) {
            return host;
        }
        String[] parts = host.split("\\.");
        if (parts.length <= 2) {
            return host;
        }
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (ThreatData.SECOND_LEVEL_SUFFIXES.contains(lastTwo)) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }

    /** The ending after the registered name: "com" or "co.in". */
    public static String publicSuffix(String host) {
        String registered = registeredDomain(host);
        int dot = registered.indexOf('.');
        return dot < 0 ? "" : registered.substring(dot + 1);
    }

    /** Everything before the registered domain: login.secure for login.secure.example.com. */
    public static String subdomain(String host) {
        String registered = registeredDomain(host);
        if (host.length() <= registered.length()) {
            return "";
        }
        return host.substring(0, host.length() - registered.length() - 1);
    }

    /** Number of subdomain levels, ignoring a leading "www". */
    public static int subdomainDepth(String host) {
        String sub = subdomain(host);
        if (sub.isEmpty()) {
            return 0;
        }
        String[] parts = sub.split("\\.");
        int depth = parts.length;
        if (parts[0].equals("www")) {
            depth--;
        }
        return depth;
    }
}
