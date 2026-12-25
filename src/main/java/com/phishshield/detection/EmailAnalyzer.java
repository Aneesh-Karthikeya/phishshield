package com.phishshield.detection;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Rule-based email phishing detector.
 *
 * Looks at the wording (urgency, threats, requests for passwords, rewards),
 * the sender address (look-alike domains, spoofed display names, free webmail),
 * the links (each one is run through {@link UrlAnalyzer}) and attachments.
 */
public class EmailAnalyzer {

    public static final int MAX_BODY_LENGTH = 20_000;
    private static final int MAX_LINKS_CHECKED = 15;

    /** A group of phrases that all point to the same phishing tactic. */
    private record PhraseRule(String code, String title, String why, int pointsEach, int maxPoints,
                              List<Pattern> patterns, List<String> phrases) {

        static PhraseRule of(String code, String title, String why, int pointsEach, int maxPoints, String... phrases) {
            List<Pattern> patterns = new ArrayList<>();
            for (String p : phrases) {
                patterns.add(Pattern.compile("(?<![a-z0-9])" + Pattern.quote(p) + "(?![a-z0-9])"));
            }
            return new PhraseRule(code, title, why, pointsEach, maxPoints, patterns, List.of(phrases));
        }
    }

    private static final List<PhraseRule> PHRASE_RULES = List.of(
            PhraseRule.of("URGENCY_LANGUAGE", "Urgent or time-pressure language",
                    "Phishers rush you so you act before thinking.", 6, 18,
                    "urgent", "urgently", "immediately", "immediate action", "act now", "action required",
                    "within 24 hours", "within 48 hours", "within 12 hours", "within 2 hours", "within 1 hour",
                    "as soon as possible", "right away", "final notice", "final warning", "last chance",
                    "last warning", "expires today", "expire today", "will expire", "limited time", "don't delay",
                    "do not delay", "respond now", "time-sensitive", "time sensitive", "today only", "tonight"),
            PhraseRule.of("THREAT_LANGUAGE", "Threats about your account or service",
                    "Scare tactics (blocked account, legal action) make people panic and click.", 8, 24,
                    "suspended", "suspend", "suspension", "deactivated", "deactivate", "locked", "blocked",
                    "terminated", "termination", "legal action", "unauthorized", "unauthorised",
                    "unusual activity", "suspicious activity", "unusual sign-in", "security breach",
                    "compromised", "penalty", "will be closed", "permanently deleted", "permanently closed",
                    "arrest", "disconnected", "police"),
            PhraseRule.of("CREDENTIAL_REQUEST", "Asks for passwords or personal details",
                    "Genuine organisations never ask for passwords, OTPs, PINs or card details by email or SMS.",
                    10, 30,
                    "password", "passcode", "verify your account", "verify your identity", "verify your details",
                    "confirm your identity", "confirm your account", "confirm your details", "login details",
                    "log in details", "sign in details", "update your payment", "update your billing",
                    "billing information", "payment details", "credit card", "debit card", "card number",
                    "card details", "cvv", "otp", "one-time password", "one time password", "upi pin", "atm pin",
                    "your pin", "mpin", "bank account", "account number", "account details", "net banking", "netbanking",
                    "social security", "aadhaar", "aadhar", "pan card", "pan number", "kyc", "security question",
                    "username and password", "date of birth"),
            PhraseRule.of("REWARD_BAIT", "Too-good-to-be-true offer",
                    "Prizes, refunds and cashback you did not expect are classic bait.", 8, 24,
                    "you have won", "you've won", "you won", "winner", "congratulations", "lottery", "prize",
                    "gift card", "gift voucher", "claim your", "claim now", "reward", "cash prize", "free gift",
                    "inheritance", "million dollars", "refund", "cashback", "cash back", "bonus", "lucky draw",
                    "jackpot", "selected for"),
            PhraseRule.of("MONEY_REQUEST", "Asks you to send money",
                    "Requests for fees, gift cards or crypto are a strong sign of fraud.", 10, 20,
                    "wire transfer", "bank transfer", "send money", "transfer the amount", "bitcoin", "crypto",
                    "cryptocurrency", "gift cards", "google play card", "google play gift cards", "itunes card",
                    "western union", "moneygram", "processing fee", "registration fee", "advance fee",
                    "small fee", "investment opportunity", "double your money"),
            PhraseRule.of("GENERIC_GREETING", "Generic greeting",
                    "Companies you have an account with usually greet you by name.", 10, 10,
                    "dear customer", "dear user", "dear valued customer", "dear account holder", "dear member",
                    "dear valued member", "dear client", "dear sir/madam", "dear sir or madam", "dear sir/ma'am",
                    "dear beneficiary", "dear friend", "hello user", "dear email user", "dear subscriber",
                    "dear card holder", "dear cardholder", "dear consumer"),
            PhraseRule.of("ATTACHMENT_LURE", "Pushes you to open an attachment",
                    "Attachments are a common way to deliver malware.", 10, 15,
                    "open the attached", "see attached", "see the attached", "attached file", "attached document",
                    "attached invoice", "download the attachment", "open the attachment", "enable macros",
                    "enable editing", "enable content"));

    private static final Pattern HTML_TAG_HINT =
            Pattern.compile("(?i)<(html|body|div|p|a|br|table|span|img|font|b|strong|td|tr)\\b");
    private static final Pattern URL_IN_TEXT =
            Pattern.compile("(?i)\\b((?:https?://|hxxps?://|www\\.)[^\\s<>\"'`]+)");
    private static final Pattern BARE_DOMAIN = Pattern.compile(
            "(?i)(?<![@\\w.\\-])((?:[a-z0-9-]+\\.)+(?:com|net|org|in|xyz|top|info|co|io|me|ly|link|click|online"
                    + "|site|app|biz|ru|tk|ml|ga|cf|gq|live|shop|store|cc|us|uk|support|icu|buzz)(?:/[^\\s<>\"']*)?)"
                    + "(?![\\w\\-])");
    private static final Pattern EMAIL_ADDRESS = Pattern.compile("[\\w.%+'\\-]+@[\\w\\-]+(\\.[\\w\\-]+)+");
    private static final Pattern ANCHOR =
            Pattern.compile("(?is)<a\\b[^>]*?href\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>");
    private static final Pattern DOMAIN_LIKE =
            Pattern.compile("(?i)^(https?://)?(www\\.)?([a-z0-9-]+\\.)+[a-z]{2,}(/\\S*)?$");
    private static final Pattern DANGEROUS_FILE = Pattern.compile(
            "(?i)\\b([\\w\\-]+(?:\\.[\\w\\-]+)*\\.(exe|scr|bat|cmd|msi|apk|jar|vbs|hta|iso|img|zip|rar|7z"
                    + "|docm|xlsm|pptm|htm|html|lnk))\\b");
    private static final Pattern CAPS_WORD = Pattern.compile("\\b[A-Z]{4,}\\b");

    private final UrlAnalyzer urlAnalyzer;

    public EmailAnalyzer(UrlAnalyzer urlAnalyzer) {
        this.urlAnalyzer = urlAnalyzer;
    }

    public AnalysisResult analyze(EmailMessage email) {
        if (email.body() == null || email.body().isBlank()) {
            throw new IllegalArgumentException("Please paste the email message.");
        }
        if (email.body().length() > MAX_BODY_LENGTH) {
            throw new IllegalArgumentException("The email is too long (maximum " + MAX_BODY_LENGTH + " characters).");
        }

        ScoreCard card = new ScoreCard();
        String rawBody = email.body();
        boolean isHtml = HTML_TAG_HINT.matcher(rawBody).find();
        String plainBody = isHtml ? htmlToText(rawBody) : rawBody;
        String subject = email.subject() == null ? "" : email.subject();
        String visibleText = subject + "\n" + plainBody;
        // Wording rules look at the sentences only, not at words inside web addresses.
        String normalised = normalise(withoutLinks(visibleText));

        checkWording(normalised, card);
        checkSender(email, card);
        checkLinks(rawBody, isHtml, card);
        checkAttachmentsAndFormatting(visibleText, card);

        if (!card.hasWarnings()) {
            card.info("NO_ISSUES", "No common warning signs",
                    "None of the phishing rules matched this message. Still never share passwords or OTPs, "
                            + "and verify unexpected requests through another channel.");
        }
        return card.build();
    }

    // ------------------------------------------------------------------ wording

    private void checkWording(String text, ScoreCard card) {
        for (PhraseRule rule : PHRASE_RULES) {
            List<String> matched = new ArrayList<>();
            for (int i = 0; i < rule.patterns().size(); i++) {
                if (rule.patterns().get(i).matcher(text).find()) {
                    matched.add(rule.phrases().get(i));
                }
            }
            if (!matched.isEmpty()) {
                int points = Math.min(rule.maxPoints(), matched.size() * rule.pointsEach());
                List<String> shown = matched.size() > 6 ? matched.subList(0, 6) : matched;
                card.add(rule.code(), rule.title(),
                        "Found: \"" + String.join("\", \"", shown) + "\"" + (matched.size() > 6 ? " and more" : "")
                                + ". " + rule.why(), points);
            }
        }
    }

    // ------------------------------------------------------------------ sender

    private void checkSender(EmailMessage email, ScoreCard card) {
        SenderInfo sender = SenderInfo.parse(email.sender());
        if (sender == null) {
            card.info("SENDER_NOT_GIVEN", "Sender not provided",
                    "Add the sender's email address to also check for spoofed or look-alike senders.");
            return;
        }
        if (!sender.valid()) {
            card.add("SENDER_INVALID", "Malformed sender address",
                    "\"" + sender.address() + "\" is not a valid email address.", 10);
            return;
        }

        String domain = sender.domain();
        String registered = DomainUtils.registeredDomain(domain);
        boolean senderFlagged = false;

        Optional<DomainSimilarity.BrandMatch> match = DomainSimilarity.check(domain);
        if (match.isPresent()) {
            DomainSimilarity.BrandMatch m = match.get();
            senderFlagged = true;
            if (m.kind() == DomainSimilarity.Kind.LOOKALIKE) {
                card.add("SENDER_LOOKALIKE", "Sender domain imitates a brand",
                        "The sender's domain " + domain + " imitates " + m.brand() + ": " + m.technique() + ".", 35);
            } else {
                card.add("SENDER_BRAND_MISUSE", "Brand name in an unofficial sender domain",
                        "The sender's domain " + domain + " " + m.technique() + " but is not owned by "
                                + m.brand() + ".", 20);
            }
        }

        Optional<String> claimedBrand = DomainSimilarity.brandMentionedIn(sender.displayName());
        boolean claimsOfficialBrand = false;
        if (claimedBrand.isPresent()) {
            String brand = claimedBrand.get();
            if (ThreatData.BRANDS.get(brand).contains(registered)) {
                claimsOfficialBrand = true;
            } else {
                senderFlagged = true;
                card.add("DISPLAY_NAME_SPOOF", "Sender name does not match the address",
                        "The sender name says \"" + sender.displayName() + "\" but the message comes from "
                                + domain + ", which is not an official " + brand + " domain.", 25);
            }
        }

        if (ThreatData.FREE_EMAIL_PROVIDERS.contains(registered) && !claimsOfficialBrand) {
            String name = sender.displayName().toLowerCase(Locale.ROOT);
            boolean claimsOrganisation = claimedBrand.isPresent()
                    || ThreatData.ORGANISATION_WORDS.stream()
                    .anyMatch(w -> Pattern.compile("\\b" + Pattern.quote(w) + "\\b").matcher(name).find());
            if (claimsOrganisation) {
                senderFlagged = true;
                card.add("FREE_EMAIL_ORG", "Organisation using a free email account",
                        "\"" + sender.displayName() + "\" writes from a free " + registered + " address. Banks, "
                                + "companies and colleges send official mail from their own domain.", 15);
            }
        }

        if (ThreatData.SUSPICIOUS_TLDS.contains(DomainUtils.tld(domain))) {
            senderFlagged = true;
            card.add("SENDER_SUSPICIOUS_TLD", "Sender uses a high-risk domain ending",
                    "The sender's domain ends in \"." + DomainUtils.tld(domain) + "\", which is common in spam.", 10);
        }

        Optional<String> subjectBrand = DomainSimilarity.brandMentionedIn(email.subject());
        if (subjectBrand.isPresent() && !senderFlagged
                && !ThreatData.BRANDS.get(subjectBrand.get()).contains(registered)
                && !ThreatData.isOfficialDomain(registered)) {
            card.add("BRAND_MENTION_MISMATCH", "Subject mentions a brand the sender doesn't belong to",
                    "The subject talks about " + subjectBrand.get() + " but the email is sent from " + registered
                            + ".", 10);
        }

        SenderInfo replyTo = SenderInfo.parse(email.replyTo());
        if (replyTo != null && replyTo.valid()
                && !DomainUtils.registeredDomain(replyTo.domain()).equals(registered)) {
            card.add("REPLY_TO_MISMATCH", "Replies go to a different address",
                    "The email is from " + domain + " but replies would go to " + replyTo.domain()
                            + ". Scammers do this to receive your answers.", 15);
        }

        if (!card.has("SENDER_LOOKALIKE") && !card.has("SENDER_BRAND_MISUSE") && !card.has("DISPLAY_NAME_SPOOF")
                && ThreatData.isOfficialDomain(registered)
                && !ThreatData.FREE_EMAIL_PROVIDERS.contains(registered)) {
            card.info("SENDER_KNOWN", "Sender domain is well known",
                    registered + " belongs to a well-known organisation. Note that sender addresses can be "
                            + "faked, so still check the content and links.");
        }
    }

    // ------------------------------------------------------------------ links

    private void checkLinks(String rawBody, boolean isHtml, ScoreCard card) {
        Set<String> links = new LinkedHashSet<>();

        if (isHtml) {
            Matcher a = ANCHOR.matcher(rawBody);
            boolean mismatchReported = false;
            while (a.find()) {
                String href = a.group(1).strip();
                String shownText = htmlToText(a.group(2)).strip();
                if (href.startsWith("#")) {
                    continue;
                }
                links.add(href);
                if (!mismatchReported && DOMAIN_LIKE.matcher(shownText).matches()) {
                    String shownDomain = safeRegisteredDomain(shownText);
                    String realDomain = safeRegisteredDomain(href);
                    if (shownDomain != null && realDomain != null && !shownDomain.equals(realDomain)) {
                        card.add("LINK_TEXT_MISMATCH", "Link text hides the real destination",
                                "A link shows \"" + shorten(shownText, 80) + "\" but actually opens "
                                        + realDomain + ".", 25);
                        mismatchReported = true;
                    }
                }
            }
        }

        String text = isHtml ? htmlToText(rawBody) : rawBody;
        Matcher m = URL_IN_TEXT.matcher(text);
        while (m.find()) {
            links.add(trimTrailingPunctuation(m.group(1)));
        }
        String withoutUrlsAndEmails = EMAIL_ADDRESS.matcher(URL_IN_TEXT.matcher(text).replaceAll(" ")).replaceAll(" ");
        Matcher bare = BARE_DOMAIN.matcher(withoutUrlsAndEmails);
        while (bare.find()) {
            links.add(trimTrailingPunctuation(bare.group(1)));
        }

        if (links.isEmpty()) {
            card.info("NO_LINKS", "No links found", "The message contains no web links.");
            return;
        }

        record Checked(String url, AnalysisResult result) {
        }
        List<Checked> checked = new ArrayList<>();
        for (String link : links) {
            if (checked.size() >= MAX_LINKS_CHECKED) {
                break;
            }
            try {
                checked.add(new Checked(link, urlAnalyzer.analyze(link)));
            } catch (IllegalArgumentException ignored) {
                // not a usable link – skip it
            }
        }

        for (Checked c : checked) {
            List<FindingResult> warnings = c.result().getWarnings();
            String reasons = warnings.isEmpty() ? "no warning signs"
                    : String.join(", ", warnings.stream().limit(3).map(FindingResult::title).toList());
            card.info("LINK_CHECKED", "Link checked",
                    shorten(c.url(), 120) + " scored " + c.result().getScore() + "/100 ("
                            + c.result().getLevel().getLabel() + "): " + reasons + ".");
        }

        checked.stream().max(Comparator.comparingInt(c -> c.result().getScore())).ifPresent(worst -> {
            int score = worst.result().getScore();
            String reasons = String.join(", ",
                    worst.result().getWarnings().stream().limit(3).map(FindingResult::title).toList());
            if (score >= 60) {
                card.add("HIGH_RISK_LINK", "Contains a high-risk link",
                        shorten(worst.url(), 120) + " scored " + score + "/100: " + reasons + ".", 30);
            } else if (score >= 30) {
                card.add("SUSPICIOUS_LINK", "Contains a suspicious link",
                        shorten(worst.url(), 120) + " scored " + score + "/100: " + reasons + ".", 15);
            }
        });

        if (links.size() > 5) {
            card.add("MANY_LINKS", "Many links",
                    "The message contains " + links.size() + " links, which is common in spam.", 5);
        }
    }

    // ------------------------------------------------------------------ attachments & formatting

    private void checkAttachmentsAndFormatting(String visibleText, ScoreCard card) {
        Matcher file = DANGEROUS_FILE.matcher(withoutLinks(visibleText));
        if (file.find()) {
            card.add("DANGEROUS_ATTACHMENT", "Mentions a risky file",
                    "The message refers to \"" + file.group(1) + "\". ." + file.group(2).toLowerCase(Locale.ROOT)
                            + " files can contain malware or fake login pages.", 20);
        }

        long exclamations = visibleText.chars().filter(c -> c == '!').count();
        Matcher caps = CAPS_WORD.matcher(visibleText);
        int capsWords = 0;
        while (caps.find()) {
            capsWords++;
        }
        if (exclamations >= 3 || visibleText.contains("!!") || capsWords >= 4) {
            List<String> parts = new ArrayList<>();
            if (exclamations >= 3 || visibleText.contains("!!")) {
                parts.add(exclamations + " exclamation marks");
            }
            if (capsWords >= 4) {
                parts.add(capsWords + " words in capital letters");
            }
            card.add("PRESSURE_FORMATTING", "Shouting style formatting",
                    "The message uses " + String.join(" and ", parts) + " to create excitement or panic.", 5);
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Removes web addresses and email addresses from text. */
    private static String withoutLinks(String text) {
        String t = URL_IN_TEXT.matcher(text).replaceAll(" ");
        t = EMAIL_ADDRESS.matcher(t).replaceAll(" ");
        return BARE_DOMAIN.matcher(t).replaceAll(" ");
    }

    static String htmlToText(String html) {
        String t = html.replaceAll("(?is)<(script|style)[^>]*>.*?</\\1>", " ")
                .replaceAll("(?i)<br\\s*/?>|</p>|</div>|</li>|</tr>|</h[1-6]>", "\n")
                .replaceAll("(?s)<[^>]+>", " ");
        return t.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
    }

    private static String normalise(String text) {
        return text.toLowerCase(Locale.ROOT)
                .replace('\u2019', '\'').replace('\u2018', '\'')
                .replace('\u201C', '"').replace('\u201D', '"')
                .replaceAll("\\s+", " ");
    }

    private static String trimTrailingPunctuation(String url) {
        String u = url;
        while (!u.isEmpty() && ".,;:!?)]}'\"".indexOf(u.charAt(u.length() - 1)) >= 0) {
            u = u.substring(0, u.length() - 1);
        }
        return u;
    }

    private static String safeRegisteredDomain(String link) {
        try {
            ParsedUrl p = UrlParser.parse(link);
            return p.opaque() ? null : DomainUtils.registeredDomain(p.host());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String shorten(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
