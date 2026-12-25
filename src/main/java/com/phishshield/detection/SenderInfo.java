package com.phishshield.detection;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A parsed "From" (or "Reply-To") value such as  "PayPal Support" &lt;help@paypa1.com&gt;
 *
 * @param displayName the name part ("PayPal Support"), may be empty
 * @param address     the email address
 * @param domain      the part after '@', lower case
 * @param valid       whether the address has a valid format
 */
public record SenderInfo(String displayName, String address, String domain, boolean valid) {

    private static final Pattern NAME_AND_ADDRESS = Pattern.compile("^\\s*\"?([^\"<]*?)\"?\\s*<\\s*([^<>\\s]+)\\s*>\\s*$");
    private static final Pattern ADDRESS_IN_TEXT = Pattern.compile("[^\\s<>\"(),;]+@[^\\s<>\"(),;]+");
    private static final Pattern VALID_ADDRESS =
            Pattern.compile("^[A-Za-z0-9._%+'\\-]+@([A-Za-z0-9\\-]+\\.)+[A-Za-z]{2,}$");

    /** Returns null when the text is blank. */
    public static SenderInfo parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String text = raw.strip();
        String name;
        String address;

        Matcher m = NAME_AND_ADDRESS.matcher(text);
        if (m.matches()) {
            name = m.group(1).strip();
            address = m.group(2).strip();
        } else {
            Matcher inText = ADDRESS_IN_TEXT.matcher(text);
            if (inText.find()) {
                address = inText.group();
                name = (text.substring(0, inText.start()) + text.substring(inText.end()))
                        .replaceAll("[\"<>]", "").strip();
            } else {
                address = text;
                name = "";
            }
        }

        boolean valid = VALID_ADDRESS.matcher(address).matches();
        int at = address.lastIndexOf('@');
        String domain = at >= 0 ? address.substring(at + 1).toLowerCase(Locale.ROOT) : "";
        return new SenderInfo(name, address, domain, valid);
    }
}
