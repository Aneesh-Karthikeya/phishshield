package com.phishshield.detection;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Rule-based URL phishing detector.
 *
 * Every rule that matches adds points to the risk score and records WHY it
 * matched, so the user gets an explainable result. The URL is only examined
 * as text: it is never opened, downloaded or contacted.
 */
public class UrlAnalyzer {

    public static final int MAX_URL_LENGTH = 2048;

    private static final Pattern PERCENT_ENCODED = Pattern.compile("%[0-9a-fA-F]{2}");
    private static final Pattern PROTOCOL_IN_HOST = Pattern.compile("(^|[.-])https?([.-]|$)");
    private static final Pattern UPI_ID = Pattern.compile("^[\\w.\\-]{2,}@[a-zA-Z][a-zA-Z0-9]{1,}$");
    private static final List<String> UPI_LURE_WORDS = List.of(
            "refund", "prize", "reward", "cashback", "lottery", "winner", "won", "gift", "bonus",
            "kyc", "receive", "claim", "lucky", "offer", "jackpot");

    public AnalysisResult analyze(String rawUrl) {
        if (rawUrl != null && rawUrl.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException("URL is too long (maximum " + MAX_URL_LENGTH + " characters).");
        }
        ParsedUrl url = UrlParser.parse(rawUrl);
        ScoreCard card = new ScoreCard();

        if (url.opaque()) {
            checkOpaqueScheme(url, card);
        } else if (url.scheme().equals("upi")) {
            checkUpiPayment(url, card);
        } else {
            checkScheme(url, card);
            boolean trusted = checkHost(url, card);
            checkPathAndQuery(url, card, trusted);
            checkLength(url, card);
        }

        if (!card.hasWarnings()) {
            card.info("NO_ISSUES", "No common warning signs",
                    "None of the phishing rules matched this link. Stay careful anyway: brand-new phishing "
                            + "sites can look completely normal.");
        }
        return card.build();
    }

    // ------------------------------------------------------------------ scheme

    private void checkOpaqueScheme(ParsedUrl url, ScoreCard card) {
        switch (url.scheme()) {
            case "javascript", "vbscript" -> card.add("SCRIPT_LINK", "Link runs code",
                    "This link starts with \"" + url.scheme() + ":\" so it runs a script in your browser instead of "
                            + "opening a web page. Attackers use this to steal data or cookies.", 60);
            case "data" -> card.add("DATA_URL", "Whole page hidden inside the link",
                    "\"data:\" links carry an entire page inside the address itself, so there is no real website "
                            + "behind it. This trick is used to show fake login forms.", 50);
            case "mailto", "tel", "sms" -> card.info("APP_LINK", "Opens an app, not a website",
                    "This link opens your " + switch (url.scheme()) {
                        case "mailto" -> "email app";
                        case "tel" -> "phone dialer";
                        default -> "messaging app";
                    } + ". Check who you are contacting before sending anything.");
            case "file" -> card.add("LOCAL_FILE", "Opens a file on your computer",
                    "\"file:\" links open files directly from a disk or network share, which can run malware.", 25);
            default -> card.add("UNUSUAL_SCHEME", "Unusual link type",
                    "Links starting with \"" + url.scheme() + ":\" are rarely used on normal websites.", 20);
        }
    }

    private void checkScheme(ParsedUrl url, ScoreCard card) {
        switch (url.scheme()) {
            case "https" -> card.info("HTTPS", "Uses HTTPS",
                    "The connection would be encrypted. Note: phishing sites use HTTPS too, so the padlock "
                            + "alone does not prove a site is genuine.");
            case "http" -> {
                if (url.schemeProvided()) {
                    card.add("NO_HTTPS", "Insecure HTTP connection",
                            "The link uses http:// instead of https://, so anything you type (like a password) "
                                    + "travels unencrypted. Genuine login and payment pages always use HTTPS.", 15);
                } else {
                    card.add("NO_PROTOCOL", "No protocol given",
                            "The link has no http:// or https:// at the start. Browsers may open it over "
                                    + "insecure HTTP.", 5);
                }
            }
            case "ftp" -> card.add("FTP_LINK", "File-transfer link",
                    "ftp:// links download files directly and are unencrypted.", 15);
            default -> card.add("UNUSUAL_SCHEME", "Unusual protocol",
                    "\"" + url.scheme() + "://\" is not a normal web protocol.", 20);
        }
    }

    // ------------------------------------------------------------------ host

    /** Runs all domain checks. Returns true if the domain belongs to a well-known organisation. */
    private boolean checkHost(ParsedUrl url, ScoreCard card) {
        String host = url.host();

        if (url.userInfo() != null) {
            card.add("AT_SYMBOL", "'@' trick in the address",
                    "Browsers ignore everything before '@'. The link shows \"" + url.userInfo()
                            + "\" but actually opens " + host + ".", 30);
            DomainSimilarity.brandMentionedIn(url.userInfo()).ifPresent(brand ->
                    card.add("FAKE_BRAND_BEFORE_AT", "Brand name used as a decoy",
                            "\"" + brand + "\" is placed before the '@' so the link looks like it belongs to "
                                    + brand + ", but the browser will open " + host + ".", 20));
        }
        if (url.invalidPort()) {
            card.add("MALFORMED_ADDRESS", "Malformed address",
                    "The part after ':' in the domain is not a valid port number.", 10);
        } else if (url.port() != -1 && url.port() != 80 && url.port() != 443) {
            card.add("UNUSUAL_PORT", "Non-standard port",
                    "The link uses port " + url.port() + ". Normal websites use the default ports (80/443); "
                            + "unusual ports are common on hacked or temporary servers.", 10);
        }

        if (DomainUtils.isObfuscatedIp(host)) {
            card.add("OBFUSCATED_IP", "Disguised IP address",
                    "\"" + host + "\" is an IP address written in a disguised numeric form to hide where the "
                            + "link really goes.", 45);
            return false;
        }
        if (DomainUtils.isIpv4(host) || DomainUtils.isIpv6(host)) {
            card.add("IP_ADDRESS", "IP address instead of a domain name",
                    "The link points to the raw IP address " + host + " instead of a named website. "
                            + "Real companies use domain names.", 30);
            return false;
        }

        if (host.chars().anyMatch(c -> c > 127)) {
            card.add("NON_ASCII_DOMAIN", "Look-alike characters in domain",
                    "The domain contains non-English letters. Some of them look identical to normal letters "
                            + "(for example a Cyrillic \"a\" and a Latin \"a\"), a trick called a homograph attack.",
                    30);
        }
        if (host.contains("xn--")) {
            card.add("PUNYCODE", "Encoded international domain",
                    "The domain uses \"xn--\" (punycode) encoding, which can hide look-alike characters.", 25);
        }
        DomainSimilarity.homographOf(host).ifPresent(lookalike ->
                card.add("HOMOGRAPH_ATTACK", "Disguised copy of a real domain",
                        "With its foreign letters replaced, this domain reads \"" + lookalike + "\". It is built "
                                + "to look exactly like that site in the address bar, but it is a different website.",
                        40));
        if (host.contains("%")) {
            card.add("ENCODED_DOMAIN", "Encoded characters in domain",
                    "The domain name contains %-encoded characters, which is never needed for a real website.", 20);
        }

        String registered = DomainUtils.registeredDomain(host);
        boolean trusted = ThreatData.isOfficialDomain(registered);
        if (trusted) {
            card.info("KNOWN_DOMAIN", "Well-known domain",
                    registered + " belongs to a well-known organisation.");
        }

        if (ThreatData.SHORTENERS.contains(registered) || ThreatData.SHORTENERS.contains(host)) {
            card.add("SHORTENED_URL", "Shortened link",
                    host + " is a link-shortening service, so the real destination is hidden until you click.", 15);
        }

        DomainSimilarity.check(host).ifPresent(match -> {
            String official = String.join(", ", match.officialDomains().stream().limit(3).toList());
            if (match.kind() == DomainSimilarity.Kind.LOOKALIKE) {
                card.add("LOOKALIKE_DOMAIN", "Look-alike of a well-known brand",
                        capitalise(match.technique()) + ". The real " + match.brand() + " uses " + official
                                + ", but this link belongs to " + registered + ".", 40);
            } else {
                card.add("BRAND_MISUSE", "Brand name on an unofficial domain",
                        "The address " + match.technique() + ", but the site really belongs to " + registered
                                + ", which is not an official " + match.brand() + " domain (" + official + ").", 25);
            }
        });

        if (!trusted) {
            checkDomainStructure(host, registered, card);
        }
        return trusted;
    }

    private void checkDomainStructure(String host, String registered, ScoreCard card) {
        // "paypal.com.secure-login.xyz": a real-looking domain used as a mere subdomain.
        String sub = DomainUtils.subdomain(host);
        if (!sub.isEmpty()) {
            String[] labels = sub.split("\\.");
            for (int i = 1; i < labels.length; i++) {
                if (ThreatData.COMMON_TLD_LABELS.contains(labels[i])) {
                    String fake = labels[i - 1] + "." + labels[i];
                    card.add("DECEPTIVE_SUBDOMAIN", "Fake domain at the start",
                            "The address begins with \"" + fake + "\" to look familiar, but that is only a "
                                    + "subdomain. The real site is " + registered + ".", 20);
                    break;
                }
            }
        }

        int depth = DomainUtils.subdomainDepth(host);
        if (depth >= 3) {
            card.add("MANY_SUBDOMAINS", "Unusual subdomain structure",
                    "The address has " + depth + " levels of subdomains (" + sub + "). Long chains are used to "
                            + "push the real domain out of view on small screens.", 15);
        }

        long hyphens = host.replace("xn--", "").chars().filter(c -> c == '-').count();
        if (hyphens >= 2) {
            card.add("HYPHENATED_DOMAIN", "Several hyphens in domain",
                    "The domain contains " + hyphens + " hyphens. Phishing domains often join words like "
                            + "\"secure-login-update\" to look official.", 10);
        } else if (hyphens == 1) {
            card.add("HYPHENATED_DOMAIN", "Hyphen in domain",
                    "Hyphenated domains are cheap to register and often imitate real ones (e.g. bank-secure.com).", 5);
        }

        String tld = DomainUtils.tld(host);
        if (ThreatData.SUSPICIOUS_TLDS.contains(tld)) {
            card.add("SUSPICIOUS_TLD", "High-risk domain ending",
                    "Domains ending in \"." + tld + "\" are very cheap or free and are heavily used for phishing "
                            + "and spam.", 15);
        }

        if (host.length() > 40) {
            card.add("LONG_DOMAIN", "Very long domain name",
                    "The domain is " + host.length() + " characters long. Long names hide the real site "
                            + "in the address bar.", 10);
        }

        String name = registered.contains(".") ? registered.substring(0, registered.indexOf('.')) : registered;
        long digits = name.chars().filter(Character::isDigit).count();
        if (digits >= 4) {
            card.add("MANY_DIGITS", "Many numbers in domain",
                    "\"" + name + "\" contains " + digits + " digits, which is typical of randomly generated "
                            + "phishing domains.", 5);
        }

        if (PROTOCOL_IN_HOST.matcher(host).find()) {
            card.add("PROTOCOL_IN_DOMAIN", "\"http\" used inside the domain",
                    "The domain name itself contains \"http\"/\"https\" to look secure, which no real site needs.", 15);
        }
    }

    // ------------------------------------------------------------------ path & query

    private void checkPathAndQuery(ParsedUrl url, ScoreCard card, boolean trusted) {
        String path = url.path().toLowerCase(Locale.ROOT);
        String query = url.query().toLowerCase(Locale.ROOT);

        if (!trusted) {
            Set<String> found = findKeywords(url.host() + " " + path + " " + query);
            if (!found.isEmpty()) {
                int points = Math.min(24, found.size() * 6);
                card.add("SUSPICIOUS_KEYWORDS", "Phishing-style keywords",
                        "Found: " + String.join(", ", found) + ". Phishing links use words like these to look "
                                + "official or to push you to sign in or pay.", points);
            }
        }

        if (query.contains("=http") || query.contains("%3a%2f%2f") || path.contains("//")) {
            card.add("EMBEDDED_REDIRECT", "Hidden redirect",
                    "The link contains a second web address inside it, so it may forward you to a different site.",
                    10);
        }

        String lastSegment = path.substring(path.lastIndexOf('/') + 1);
        int dot = lastSegment.lastIndexOf('.');
        if (dot >= 0) {
            String ext = lastSegment.substring(dot + 1);
            if (ThreatData.DANGEROUS_EXTENSIONS.contains(ext)) {
                card.add("DANGEROUS_FILE", "Downloads a risky file",
                        "The link points to a \"." + ext + "\" file (" + lastSegment + "). Files like this can "
                                + "install malware. Never open downloads from unexpected links.", 20);
            }
        }

        Matcher encoded = PERCENT_ENCODED.matcher(url.original());
        int encodedCount = 0;
        while (encoded.find()) {
            encodedCount++;
        }
        if (encodedCount > 5) {
            card.add("HEAVY_ENCODING", "Heavily encoded characters",
                    "The link contains " + encodedCount + " %-encoded characters, often used to hide what the "
                            + "link really says.", 10);
        }
    }

    private Set<String> findKeywords(String text) {
        Set<String> found = new LinkedHashSet<>();
        String[] tokens = text.split("[^a-z0-9]+");
        for (String keyword : ThreatData.URL_KEYWORDS) {
            for (String token : tokens) {
                if (token.contains(keyword)) {
                    found.add(keyword);
                    break;
                }
            }
        }
        for (String token : tokens) {
            if (ThreatData.SHORT_URL_KEYWORDS.contains(token)) {
                found.add(token);
            }
        }
        // "security" and "secure" describe the same idea – report it once.
        if (found.contains("security")) {
            found.remove("secure");
        }
        return found.size() > 6 ? new LinkedHashSet<>(new ArrayList<>(found).subList(0, 6)) : found;
    }

    private void checkLength(ParsedUrl url, ScoreCard card) {
        int length = url.original().length();
        if (length > 100) {
            card.add("LONG_URL", "Very long URL",
                    "The link is " + length + " characters long. Long links hide suspicious parts out of view.", 10);
        } else if (length > 75) {
            card.add("LONG_URL", "Long URL",
                    "The link is " + length + " characters long, longer than most genuine links.", 5);
        }
    }

    // ------------------------------------------------------------------ UPI QR codes

    private void checkUpiPayment(ParsedUrl url, ScoreCard card) {
        Map<String, String> params = parseQuery(url.query());
        String payee = params.get("pa");
        String payeeName = params.get("pn");
        String amount = params.get("am");
        String note = params.get("tn");

        card.add("UPI_PAYMENT", "Starts a UPI payment",
                "This opens a payment of money FROM your account to "
                        + (payee != null ? payee : "an unknown UPI ID")
                        + (payeeName != null ? " (" + payeeName + ")" : "")
                        + ". You never need to scan a QR code or enter your UPI PIN to RECEIVE money.", 20);

        if (amount != null && !amount.isBlank()) {
            card.add("UPI_AMOUNT", "Amount already filled in",
                    "The payment amount is pre-set to Rs. " + amount + ". Check it before approving anything.", 5);
        }

        String lureText = ((payeeName == null ? "" : payeeName) + " " + (note == null ? "" : note))
                .toLowerCase(Locale.ROOT);
        for (String word : UPI_LURE_WORDS) {
            if (Pattern.compile("\\b" + word + "\\b").matcher(lureText).find()) {
                card.add("UPI_LURE", "Payment disguised as a reward or refund",
                        "The payee name or note mentions \"" + word + "\". Scammers use such words so people "
                                + "pay money while believing they will receive it.", 35);
                break;
            }
        }

        if (payee == null || !UPI_ID.matcher(payee).matches()) {
            card.add("UPI_INVALID", "Missing or malformed UPI ID",
                    "The code does not contain a valid UPI ID (name@bank).", 10);
        }
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> params = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) {
            return params;
        }
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String key = (eq < 0 ? pair : pair.substring(0, eq)).toLowerCase(Locale.ROOT);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            try {
                value = URLDecoder.decode(value, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ignored) {
                // keep the raw value if it is not valid %-encoding
            }
            params.putIfAbsent(key, value.strip());
        }
        return params;
    }

    private static String capitalise(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
