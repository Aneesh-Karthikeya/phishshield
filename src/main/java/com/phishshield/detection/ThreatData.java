package com.phishshield.detection;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reference data used by the detection rules: well-known brands and their
 * official domains, risky top-level domains, link shorteners and keywords.
 *
 * Add more entries here to make the detector smarter.
 */
public final class ThreatData {

    private ThreatData() {
    }

    /**
     * Brands that phishers commonly imitate, mapped to the registered domains
     * that the real organisation uses. The key is what we look for inside a
     * suspicious domain name (letters only, lower case).
     */
    public static final Map<String, List<String>> BRANDS;

    static {
        Map<String, List<String>> b = new LinkedHashMap<>();
        b.put("paypal", List.of("paypal.com", "paypal.me", "paypalobjects.com"));
        b.put("google", List.of("google.com", "google.co.in", "google.co.uk", "googleusercontent.com",
                "googleapis.com", "gstatic.com", "youtube.com", "gmail.com", "withgoogle.com", "g.co"));
        b.put("gmail", List.of("gmail.com", "google.com"));
        b.put("youtube", List.of("youtube.com", "youtu.be", "google.com"));
        b.put("microsoft", List.of("microsoft.com", "live.com", "outlook.com", "office.com", "office365.com",
                "microsoftonline.com", "msn.com", "bing.com", "windows.com", "xbox.com", "sharepoint.com",
                "onedrive.com", "azure.com", "skype.com"));
        b.put("outlook", List.of("outlook.com", "live.com", "microsoft.com", "office.com"));
        b.put("office365", List.of("office.com", "office365.com", "microsoft.com", "microsoftonline.com"));
        b.put("onedrive", List.of("onedrive.com", "live.com", "microsoft.com"));
        b.put("apple", List.of("apple.com", "icloud.com", "me.com"));
        b.put("icloud", List.of("icloud.com", "apple.com"));
        b.put("amazon", List.of("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca",
                "amazonaws.com", "amazon.jobs", "amazonpay.in", "primevideo.com", "a.co"));
        b.put("facebook", List.of("facebook.com", "fb.com", "facebook.net", "fbcdn.net", "meta.com", "messenger.com"));
        b.put("instagram", List.of("instagram.com", "cdninstagram.com"));
        b.put("whatsapp", List.of("whatsapp.com", "whatsapp.net", "wa.me"));
        b.put("netflix", List.of("netflix.com", "nflxext.com"));
        b.put("linkedin", List.of("linkedin.com", "lnkd.in"));
        b.put("twitter", List.of("twitter.com", "x.com", "t.co"));
        b.put("dropbox", List.of("dropbox.com", "dropboxusercontent.com", "db.tt"));
        b.put("github", List.of("github.com", "github.io", "githubusercontent.com"));
        b.put("yahoo", List.of("yahoo.com", "yahoo.co.in", "ymail.com"));
        b.put("ebay", List.of("ebay.com", "ebay.in", "ebay.co.uk"));
        b.put("adobe", List.of("adobe.com"));
        b.put("docusign", List.of("docusign.com", "docusign.net"));
        b.put("spotify", List.of("spotify.com"));
        b.put("telegram", List.of("telegram.org", "t.me"));
        b.put("coinbase", List.of("coinbase.com"));
        b.put("binance", List.of("binance.com"));
        b.put("chase", List.of("chase.com", "jpmorganchase.com"));
        b.put("wellsfargo", List.of("wellsfargo.com", "wf.com"));
        b.put("bankofamerica", List.of("bankofamerica.com", "bofa.com"));
        b.put("dhl", List.of("dhl.com", "dhl.co.in", "dhl.de"));
        b.put("fedex", List.of("fedex.com"));
        // ---- Indian banks, payment apps and services ----
        b.put("sbi", List.of("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "bank.sbi"));
        b.put("onlinesbi", List.of("onlinesbi.sbi", "onlinesbi.com", "sbi.co.in"));
        b.put("hdfc", List.of("hdfcbank.com", "hdfc.com"));
        b.put("hdfcbank", List.of("hdfcbank.com", "hdfc.com"));
        b.put("icici", List.of("icicibank.com", "icicidirect.com"));
        b.put("icicibank", List.of("icicibank.com"));
        b.put("axisbank", List.of("axisbank.com"));
        b.put("kotak", List.of("kotak.com"));
        b.put("paytm", List.of("paytm.com", "paytm.in", "paytmbank.com"));
        b.put("phonepe", List.of("phonepe.com"));
        b.put("flipkart", List.of("flipkart.com"));
        b.put("irctc", List.of("irctc.co.in", "irctc.com"));
        b.put("swiggy", List.of("swiggy.com", "swiggy.in"));
        b.put("zomato", List.of("zomato.com"));
        b.put("myntra", List.of("myntra.com"));
        b.put("airtel", List.of("airtel.in", "airtel.com"));
        b.put("jio", List.of("jio.com"));
        b.put("uidai", List.of("uidai.gov.in"));
        b.put("aadhaar", List.of("uidai.gov.in"));
        b.put("incometax", List.of("incometax.gov.in"));
        b.put("epfo", List.of("epfindia.gov.in"));
        b.put("npci", List.of("npci.org.in"));
        BRANDS = Collections.unmodifiableMap(b);
    }

    /** Top-level domains that are cheap/free and very common in phishing campaigns. */
    public static final Set<String> SUSPICIOUS_TLDS = Set.of(
            "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link", "zip", "mov", "country",
            "kim", "loan", "men", "date", "racing", "review", "stream", "download", "win", "bid", "trade",
            "party", "science", "accountant", "faith", "gdn", "rest", "fit", "buzz", "monster", "cyou",
            "sbs", "icu", "cfd", "quest", "lol", "mom", "bar");

    /** URL shortening services: they hide the real destination of a link. */
    public static final Set<String> SHORTENERS = Set.of(
            "bit.ly", "bitly.com", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
            "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink", "s.id", "v.gd", "t.ly", "short.io",
            "tr.im", "x.co", "soo.gd", "clck.ru", "shorte.st", "adf.ly", "qrco.de", "u.to", "tiny.one");

    /** Free webmail providers: real banks and companies do not send from these. */
    public static final Set<String> FREE_EMAIL_PROVIDERS = Set.of(
            "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com", "outlook.com",
            "hotmail.com", "live.com", "msn.com", "aol.com", "icloud.com", "me.com", "protonmail.com",
            "proton.me", "zoho.com", "gmx.com", "mail.com", "yandex.com", "rediffmail.com", "mail.ru",
            "tutanota.com");

    /**
     * Words that phishing URLs use to look official or to push the victim to log in.
     * Long words match inside other words ("accountupdate"); short ones must match exactly.
     */
    public static final List<String> URL_KEYWORDS = List.of(
            "login", "signin", "logon", "verify", "verification", "secure", "security", "account",
            "update", "confirm", "banking", "password", "passwd", "credential", "wallet", "suspend",
            "unlock", "billing", "invoice", "payment", "authenticate", "validate", "validation",
            "recover", "webscr", "refund", "reward", "bonus", "prize", "lucky", "claim", "support");

    public static final Set<String> SHORT_URL_KEYWORDS = Set.of("otp", "kyc", "free", "gift", "win", "pay");

    /** File types that can install malware when downloaded. */
    public static final Set<String> DANGEROUS_EXTENSIONS = Set.of(
            "exe", "scr", "bat", "cmd", "msi", "apk", "jar", "vbs", "ps1", "pif", "hta", "iso", "img",
            "zip", "rar", "7z", "docm", "xlsm", "pptm", "lnk");

    /** Two-part endings where the real domain is the label before them (example.co.in). */
    public static final Set<String> SECOND_LEVEL_SUFFIXES = Set.of(
            "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in",
            "ac.in", "edu.in", "res.in", "gov.in", "nic.in", "com.au", "net.au", "org.au", "edu.au",
            "gov.au", "co.nz", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.sg", "com.my", "co.za",
            "com.mx", "com.tr", "co.kr", "com.pk", "com.bd", "com.ng", "co.id");

    /** Everyday words that happen to be one letter away from a brand name (finance ~ binance). */
    public static final Set<String> COMMON_WORDS = Set.of(
            "finance", "tomato", "tomatoes", "cloud", "clouds", "mantra", "goggle", "goggles", "aircel",
            "amazing", "phones", "spotty", "outlooks");

    /** Labels that look like the end of a real domain when they appear in the middle of one. */
    public static final Set<String> COMMON_TLD_LABELS = Set.of("com", "net", "org", "in", "co", "gov", "edu", "info");

    /** Words in a sender's display name that claim to be an organisation. */
    public static final List<String> ORGANISATION_WORDS = List.of(
            "bank", "support", "security", "team", "service", "helpdesk", "help desk", "admin", "department",
            "customer care", "billing", "account", "official", "verification", "principal", "director",
            "hr", "it desk", "payroll", "income tax", "government");

    /** Returns true when the registered domain belongs to any well-known brand. */
    public static boolean isOfficialDomain(String registeredDomain) {
        for (List<String> domains : BRANDS.values()) {
            if (domains.contains(registeredDomain)) {
                return true;
            }
        }
        return false;
    }
}
