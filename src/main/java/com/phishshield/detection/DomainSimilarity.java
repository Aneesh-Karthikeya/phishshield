package com.phishshield.detection;

import java.net.IDN;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Detects domains that imitate well-known brands.
 *
 * Three techniques are combined:
 *  1. Character substitution ("leetspeak"): paypa1 -> paypal, g00gle -> google, rnicrosoft -> microsoft
 *  2. Edit distance (Levenshtein): amazom, gooogle, micosoft are one or two typos away
 *  3. Brand name placed on someone else's domain: paypal.secure-login.xyz, netflix-billing.com
 * Domains written with foreign look-alike letters (homographs) are first converted
 * to their Latin "skeleton", so "xn--pple-43d.com" is compared as "apple.com".
 */
public final class DomainSimilarity {

    /** How the brand was imitated. */
    public enum Kind {
        /** Letters were swapped or mistyped to look like the brand (paypa1, gooogle). */
        LOOKALIKE,
        /** The real brand name is used, but on a domain the brand does not own. */
        BRAND_MISUSE
    }

    public record BrandMatch(String brand, String matchedText, Kind kind, String technique) {
        public List<String> officialDomains() {
            return ThreatData.BRANDS.getOrDefault(brand, List.of());
        }
    }

    /** Cyrillic, Greek and accented letters that look like Latin ones. */
    private static final Map<Character, Character> CONFUSABLES = Map.ofEntries(
            Map.entry('\u0430', 'a'), Map.entry('\u0435', 'e'), Map.entry('\u043E', 'o'),
            Map.entry('\u0440', 'p'), Map.entry('\u0441', 'c'), Map.entry('\u0443', 'y'),
            Map.entry('\u0445', 'x'), Map.entry('\u0456', 'i'), Map.entry('\u0458', 'j'),
            Map.entry('\u0455', 's'), Map.entry('\u0501', 'd'), Map.entry('\u0261', 'g'),
            Map.entry('\u04CF', 'l'), Map.entry('\u03BF', 'o'), Map.entry('\u03B1', 'a'),
            Map.entry('\u03BD', 'v'), Map.entry('\u03C1', 'p'), Map.entry('\u03BA', 'k'),
            Map.entry('\u03B9', 'i'), Map.entry('\u0131', 'i'), Map.entry('\u00E0', 'a'),
            Map.entry('\u00E1', 'a'), Map.entry('\u00E2', 'a'), Map.entry('\u00E4', 'a'),
            Map.entry('\u00E9', 'e'), Map.entry('\u00E8', 'e'), Map.entry('\u00EA', 'e'),
            Map.entry('\u00ED', 'i'), Map.entry('\u00EF', 'i'), Map.entry('\u00F3', 'o'),
            Map.entry('\u00F6', 'o'), Map.entry('\u00F4', 'o'), Map.entry('\u00FA', 'u'),
            Map.entry('\u00FC', 'u'), Map.entry('\u00E7', 'c'), Map.entry('\u00F1', 'n'));

    private DomainSimilarity() {
    }

    /**
     * If the host uses foreign letters to look EXACTLY like a well-known domain
     * (e.g. "xn--pple-43d.com" displays as a Cyrillic "apple.com"), returns that real domain.
     */
    public static Optional<String> homographOf(String host) {
        if (host == null) {
            return Optional.empty();
        }
        String skeleton = skeleton(host);
        if (skeleton.equals(host)) {
            return Optional.empty();
        }
        String registered = DomainUtils.registeredDomain(skeleton);
        return ThreatData.isOfficialDomain(registered) ? Optional.of(registered) : Optional.empty();
    }

    /** Converts punycode/unicode look-alike letters to plain Latin letters where possible. */
    static String skeleton(String host) {
        String unicode = host;
        if (host.contains("xn--")) {
            try {
                unicode = IDN.toUnicode(host, IDN.ALLOW_UNASSIGNED);
            } catch (IllegalArgumentException e) {
                return host;
            }
        }
        if (unicode.chars().allMatch(c -> c < 128)) {
            return unicode;
        }
        StringBuilder sb = new StringBuilder(unicode.length());
        for (char c : unicode.toLowerCase(Locale.ROOT).toCharArray()) {
            if (c < 128) {
                sb.append(c);
            } else {
                Character latin = CONFUSABLES.get(c);
                if (latin == null) {
                    return host; // genuinely foreign-language domain, not a disguise
                }
                sb.append(latin.charValue());
            }
        }
        return sb.toString();
    }

    /** Checks a host name such as "paypa1-security-login.example.com". */
    public static Optional<BrandMatch> check(String rawHost) {
        if (rawHost == null || rawHost.isBlank() || DomainUtils.isIpAddress(rawHost)) {
            return Optional.empty();
        }
        String host = skeleton(rawHost);
        String registered = DomainUtils.registeredDomain(host);
        if (ThreatData.isOfficialDomain(registered)) {
            return Optional.empty();
        }

        // Remove the public ending (".com", ".co.in") – only the names matter.
        String suffix = DomainUtils.publicSuffix(host);
        String names = suffix.isEmpty() ? host : host.substring(0, host.length() - suffix.length() - 1);

        Set<String> tokens = new LinkedHashSet<>();
        for (String label : names.split("\\.")) {
            if (label.isEmpty() || label.equals("www")) {
                continue;
            }
            // Single words first ("paypa1"), then the whole label ("paypa1-security-login"),
            // so the clearest explanation is reported.
            for (String piece : label.split("[-_]")) {
                if (!piece.isEmpty()) {
                    tokens.add(piece);
                }
            }
            tokens.add(label);
        }

        List<BrandMatch> matches = new ArrayList<>();
        for (Map.Entry<String, List<String>> entry : ThreatData.BRANDS.entrySet()) {
            String brand = entry.getKey();
            if (entry.getValue().contains(registered)) {
                continue; // this host really belongs to the brand
            }
            for (String token : tokens) {
                BrandMatch match = compare(token, brand);
                if (match != null) {
                    matches.add(match);
                }
            }
        }
        // Prefer look-alikes (more deceptive) and longer brand names (more specific).
        return matches.stream()
                .min(Comparator.comparing((BrandMatch m) -> m.kind() == Kind.LOOKALIKE ? 0 : 1)
                        .thenComparing(m -> -m.brand().length()));
    }

    /** Finds a brand name mentioned in free text such as an email display name ("PayPal Support"). */
    public static Optional<String> brandMentionedIn(String text) {
        if (text == null || text.isBlank()) {
            return Optional.empty();
        }
        String lower = text.toLowerCase(Locale.ROOT);
        String squashed = lower.replaceAll("[^a-z0-9]", "");
        Set<String> words = Set.of(lower.split("[^a-z0-9]+"));
        String best = null;
        for (String brand : ThreatData.BRANDS.keySet()) {
            boolean found = brand.length() >= 5 ? squashed.contains(brand) : words.contains(brand);
            if (found && (best == null || brand.length() > best.length())) {
                best = brand;
            }
        }
        return Optional.ofNullable(best);
    }

    private static BrandMatch compare(String token, String brand) {
        if (token.length() < 2) {
            return null;
        }
        if (token.equals(brand)) {
            return new BrandMatch(brand, token, Kind.BRAND_MISUSE, "uses the brand name \"" + brand + "\"");
        }
        Set<String> variants = deLeet(token);
        for (String v : variants) {
            if (!v.equals(token) && v.equals(brand)) {
                return new BrandMatch(brand, token, Kind.LOOKALIKE,
                        "\"" + token + "\" swaps characters to look like \"" + brand + "\"");
            }
        }
        // Brand hidden inside a longer word, e.g. "netflixbilling" or "paypa1secure".
        if (brand.length() >= 6) {
            if (token.contains(brand)) {
                return new BrandMatch(brand, token, Kind.BRAND_MISUSE,
                        "\"" + token + "\" contains the brand name \"" + brand + "\"");
            }
            for (String v : variants) {
                if (!v.equals(token) && v.contains(brand)) {
                    return new BrandMatch(brand, token, Kind.LOOKALIKE,
                            "\"" + token + "\" hides a disguised \"" + brand + "\"");
                }
            }
            // Typo-squatting: one or two letters different.
            // (Ordinary words like "finance" or "cloud" are skipped to avoid false alarms.)
            int maxDistance = brand.length() >= 9 ? 2 : 1;
            if (Math.abs(token.length() - brand.length()) <= maxDistance
                    && !ThreatData.COMMON_WORDS.contains(token)) {
                for (String v : variants) {
                    int d = levenshtein(v, brand);
                    if (d >= 1 && d <= maxDistance) {
                        return new BrandMatch(brand, token, Kind.LOOKALIKE,
                                "\"" + token + "\" is only " + d + (d == 1 ? " letter" : " letters")
                                        + " away from \"" + brand + "\"");
                    }
                }
            }
        }
        return null;
    }

    /** Undoes common character tricks so "paypa1" and "g00gle" can be compared with real names. */
    static Set<String> deLeet(String token) {
        Set<String> out = new LinkedHashSet<>();
        out.add(token);
        String asL = map(token, 'l');
        String asI = map(token, 'i');
        for (String s : List.of(asL, asI)) {
            out.add(s);
            out.add(s.replace("rn", "m").replace("vv", "w"));
        }
        out.add(token.replace("rn", "m").replace("vv", "w"));
        return out;
    }

    private static String map(String token, char forOne) {
        StringBuilder sb = new StringBuilder(token.length());
        for (char c : token.toCharArray()) {
            sb.append(switch (c) {
                case '0' -> 'o';
                case '1' -> forOne;
                case '3' -> 'e';
                case '4', '@' -> 'a';
                case '5', '$' -> 's';
                case '7' -> 't';
                case '8' -> 'b';
                case '9' -> 'g';
                case '!' -> 'i';
                default -> c;
            });
        }
        return sb.toString();
    }

    /** Classic edit distance: insertions, deletions and substitutions needed to turn a into b. */
    public static int levenshtein(String a, String b) {
        int[] previous = new int[b.length() + 1];
        int[] current = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            previous[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            current[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                current[j] = Math.min(Math.min(current[j - 1] + 1, previous[j] + 1), previous[j - 1] + cost);
            }
            int[] tmp = previous;
            previous = current;
            current = tmp;
        }
        return previous[b.length()];
    }
}
