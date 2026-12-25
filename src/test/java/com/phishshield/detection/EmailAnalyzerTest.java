package com.phishshield.detection;

import com.phishshield.model.RiskLevel;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailAnalyzerTest {

    private final EmailAnalyzer analyzer = new EmailAnalyzer(new UrlAnalyzer());

    @Test
    void fakeBillingEmailIsHighRisk() {
        AnalysisResult r = analyzer.analyze(EmailMessage.of(
                "\"Netflix Billing\" <billing@netflix-account-update.com>", null, "Your membership is on hold",
                "Dear Customer,\n\nUpdate your billing information within 24 hours or your account will be suspended."
                        + "\nhttp://netflix-account-update.com/billing"));
        assertThat(r.getLevel()).isEqualTo(RiskLevel.HIGH_RISK);
        assertThat(r.getCodes()).contains("DISPLAY_NAME_SPOOF", "GENERIC_GREETING", "URGENCY_LANGUAGE",
                "THREAT_LANGUAGE", "CREDENTIAL_REQUEST", "HIGH_RISK_LINK");
    }

    @Test
    void genuineGoogleAlertIsSafe() {
        AnalysisResult r = analyzer.analyze(EmailMessage.of(
                "Google <no-reply@accounts.google.com>", null, "Security alert",
                "New sign-in to your Google Account on a Windows device. If this was you, you don't need to do "
                        + "anything.\nhttps://myaccount.google.com/notifications"));
        assertThat(r.getLevel()).isEqualTo(RiskLevel.SAFE);
    }

    @Test
    void rawEmailHeadersAreReadFromTheBody() {
        EmailMessage m = EmailMessage.of(null, null, null,
                "From: \"PayPal Service\" <service@paypal-secure-mail.com>\nReply-To: helper@gmail.com\n"
                        + "Subject: Unusual activity\n\nPlease verify your account.");
        assertThat(m.sender()).contains("paypal-secure-mail.com");
        assertThat(m.replyTo()).isEqualTo("helper@gmail.com");
        assertThat(m.subject()).isEqualTo("Unusual activity");
        assertThat(m.body()).isEqualTo("Please verify your account.");

        AnalysisResult r = analyzer.analyze(m);
        assertThat(r.getCodes()).contains("DISPLAY_NAME_SPOOF", "REPLY_TO_MISMATCH", "CREDENTIAL_REQUEST");
    }

    @Test
    void htmlLinkTextThatHidesTheRealDestination() {
        AnalysisResult r = analyzer.analyze(EmailMessage.of(null, null, "Alert",
                "<p>Click: <a href=\"http://185.22.14.9/paypal/login\">https://www.paypal.com/verify</a></p>"));
        assertThat(r.getCodes()).contains("LINK_TEXT_MISMATCH");
    }

    @Test
    void giftCardRequestFromFreeMail() {
        AnalysisResult r = analyzer.analyze(EmailMessage.of(
                "Principal Office <principal.office.urgent@gmail.com>", null, "Are you available?",
                "Please buy 5 Google Play gift cards and send me the codes right away."));
        assertThat(r.getCodes()).contains("MONEY_REQUEST", "FREE_EMAIL_ORG");
        assertThat(r.getCodes()).doesNotContain("SENDER_KNOWN");
    }

    @Test
    void wordsInsideLinksDoNotCountAsWording() {
        AnalysisResult r = analyzer.analyze(EmailMessage.of(null, null, null,
                "Hello, the notes are at https://example.org/kyc-otp-password-guide"));
        assertThat(r.getCodes()).doesNotContain("CREDENTIAL_REQUEST");
    }

    @Test
    void emptyBodyIsRejected() {
        assertThatThrownBy(() -> analyzer.analyze(EmailMessage.of("a@b.com", null, "Hi", "   ")))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
