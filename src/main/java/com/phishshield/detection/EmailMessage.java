package com.phishshield.detection;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The parts of an email the user pasted.
 * If the user pasted a raw email with headers ("From: ...", "Subject: ...")
 * into the body, {@link #of} pulls those headers out automatically.
 */
public record EmailMessage(String sender, String replyTo, String subject, String body) {

    private static final Pattern HEADER = Pattern.compile("^([A-Za-z][A-Za-z\\-]{1,30}):\\s?(.*)$");

    public static EmailMessage of(String sender, String replyTo, String subject, String body) {
        String from = blankToNull(sender);
        String reply = blankToNull(replyTo);
        String subj = blankToNull(subject);
        String text = body == null ? "" : body.replace("\r\n", "\n").replace('\r', '\n');

        // Raw email pasted? Read the header lines at the top.
        String[] lines = text.split("\n", -1);
        int i = 0;
        while (i < lines.length && lines[i].isBlank()) {
            i++;
        }
        int recognised = 0;
        int lastHeaderLine = -1;
        for (int j = i; j < lines.length; j++) {
            Matcher m = HEADER.matcher(lines[j]);
            if (!m.matches()) {
                break;
            }
            String name = m.group(1).toLowerCase(Locale.ROOT);
            String value = m.group(2).strip();
            switch (name) {
                case "from" -> {
                    if (from == null) {
                        from = blankToNull(value);
                    }
                    recognised++;
                }
                case "reply-to" -> {
                    if (reply == null) {
                        reply = blankToNull(value);
                    }
                    recognised++;
                }
                case "subject" -> {
                    if (subj == null) {
                        subj = blankToNull(value);
                    }
                    recognised++;
                }
                case "to", "date", "cc", "return-path", "sent", "message-id" -> recognised++;
                default -> {
                    // unknown header-like line: keep scanning, it may still be a header block
                }
            }
            lastHeaderLine = j;
        }
        if (recognised > 0 && lastHeaderLine >= 0) {
            StringBuilder rest = new StringBuilder();
            for (int j = lastHeaderLine + 1; j < lines.length; j++) {
                rest.append(lines[j]).append('\n');
            }
            text = rest.toString().strip();
        }
        return new EmailMessage(from, reply, subj, text.strip());
    }

    /** A readable copy of the email for the scan report. */
    public String asText() {
        StringBuilder sb = new StringBuilder();
        if (sender != null) {
            sb.append("From: ").append(sender).append('\n');
        }
        if (replyTo != null) {
            sb.append("Reply-To: ").append(replyTo).append('\n');
        }
        if (subject != null) {
            sb.append("Subject: ").append(subject).append('\n');
        }
        if (sb.length() > 0) {
            sb.append('\n');
        }
        sb.append(body);
        return sb.toString();
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.strip();
    }
}
