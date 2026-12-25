package com.phishshield.detection;

import com.phishshield.model.RiskLevel;
import com.phishshield.model.ScanType;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Turns a scan result into practical advice for the user. */
public final class Recommendations {

    private Recommendations() {
    }

    public static List<String> forResult(ScanType type, RiskLevel level, Set<String> codes) {
        List<String> tips = new ArrayList<>();
        boolean email = type == ScanType.EMAIL;

        switch (level) {
            case HIGH_RISK -> {
                if (email) {
                    tips.add("Do not click any link or open any attachment in this message.");
                    tips.add("Do not reply, and never share passwords, OTPs, PINs or card details.");
                    tips.add("If it claims to be from a company you use, contact them through their official "
                            + "app, website or phone number - not the details in the message.");
                    tips.add("Report it as phishing in your email app, then delete it.");
                } else {
                    tips.add("Do not open this link and do not enter any information on it.");
                    tips.add("If it claims to be from a company you use, type the company's official address "
                            + "into your browser yourself.");
                    tips.add("If you already entered a password there, change it now and turn on "
                            + "two-factor authentication.");
                }
                tips.add("In India you can report cyber fraud at cybercrime.gov.in or call the helpline 1930.");
            }
            case SUSPICIOUS -> {
                if (email) {
                    tips.add("Check the sender's full email address, not just the display name.");
                    tips.add("Hover over (or long-press) links to see where they really go before clicking.");
                    tips.add("If the request is unexpected, confirm it with the sender through another channel.");
                } else {
                    tips.add("Avoid opening the link until you can confirm where it came from.");
                    tips.add("Read the domain name letter by letter - look for swapped characters like 1/l and 0/o.");
                }
                tips.add("Never enter passwords, OTPs or card details on a page you reached from a link.");
            }
            case SAFE -> {
                tips.add("No major warning signs were found, but no automatic check is perfect.");
                tips.add(email
                        ? "Still never share passwords or OTPs by email, even when the message looks genuine."
                        : "Check that the address is exactly the site you expect before you log in.");
            }
        }

        if (codes.contains("SHORTENED_URL")) {
            tips.add("Shortened links hide their destination - use a link-preview service before opening them.");
        }
        if (codes.contains("NO_HTTPS")) {
            tips.add("Never type a password on a page that uses plain http://.");
        }
        if (codes.contains("LOOKALIKE_DOMAIN") || codes.contains("SENDER_LOOKALIKE")) {
            tips.add("Compare the domain with the official one carefully: attackers swap letters (l/1, o/0, rn/m).");
        }
        if (codes.contains("UPI_PAYMENT")) {
            tips.add("Scanning a QR code or entering your UPI PIN only ever SENDS money - you never need it to "
                    + "receive a refund or prize.");
        }
        if (codes.contains("DANGEROUS_FILE") || codes.contains("DANGEROUS_ATTACHMENT")) {
            tips.add("Do not download or open unexpected files, especially .exe, .apk, .zip or .html files.");
        }
        return tips;
    }
}
