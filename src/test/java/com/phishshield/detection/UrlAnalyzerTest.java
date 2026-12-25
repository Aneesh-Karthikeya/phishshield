package com.phishshield.detection;

import com.phishshield.model.RiskLevel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UrlAnalyzerTest {

    private final UrlAnalyzer analyzer = new UrlAnalyzer();

    @Test
    void projectExampleIsHighRisk() {
        AnalysisResult r = analyzer.analyze("http://paypa1-security-login.example.com");
        assertThat(r.getLevel()).isEqualTo(RiskLevel.HIGH_RISK);
        assertThat(r.getCodes()).contains("LOOKALIKE_DOMAIN", "NO_HTTPS", "SUSPICIOUS_KEYWORDS", "HYPHENATED_DOMAIN");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://www.google.com",
            "https://accounts.google.com/signin/v2/identifier?service=mail",
            "https://github.com/settings/keys",
            "https://www.onlinesbi.sbi/",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://finance.yahoo.com/quote/AAPL",
            "https://www.srmap.edu.in/"
    })
    void wellKnownSitesAreSafe(String url) {
        assertThat(analyzer.analyze(url).getLevel()).isEqualTo(RiskLevel.SAFE);
    }

    @Test
    void ipAddressIsFlagged() {
        AnalysisResult r = analyzer.analyze("http://192.168.10.25/secure/login.php");
        assertThat(r.getCodes()).contains("IP_ADDRESS", "NO_HTTPS");
        assertThat(r.getLevel()).isNotEqualTo(RiskLevel.SAFE);
    }

    @Test
    void atSymbolTrickRevealsRealHost() {
        AnalysisResult r = analyzer.analyze("https://google.com@evil-site.ru/login");
        assertThat(r.getCodes()).contains("AT_SYMBOL", "FAKE_BRAND_BEFORE_AT");
        assertThat(r.getLevel()).isEqualTo(RiskLevel.HIGH_RISK);
    }

    @Test
    void brandUsedAsSubdomainOfFakeSite() {
        AnalysisResult r = analyzer.analyze("http://paypal.com.secure-login.xyz/webscr?cmd=login");
        assertThat(r.getCodes()).contains("BRAND_MISUSE", "DECEPTIVE_SUBDOMAIN", "SUSPICIOUS_TLD");
        assertThat(r.getScore()).isGreaterThanOrEqualTo(90);
    }

    @Test
    void homographDomainIsDetected() {
        // xn--pple-43d.com is "apple.com" written with a Cyrillic first letter
        AnalysisResult r = analyzer.analyze("https://xn--pple-43d.com/");
        assertThat(r.getCodes()).contains("PUNYCODE", "HOMOGRAPH_ATTACK");
        assertThat(r.getLevel()).isEqualTo(RiskLevel.HIGH_RISK);
    }

    @Test
    void obfuscatedIpIsDetected() {
        assertThat(analyzer.analyze("http://3232235777/").getCodes()).contains("OBFUSCATED_IP");
    }

    @Test
    void shortenerAndDangerousFile() {
        assertThat(analyzer.analyze("https://bit.ly/3xYz12").getCodes()).contains("SHORTENED_URL");
        assertThat(analyzer.analyze("hxxp://evil[.]com/payload.apk").getCodes()).contains("DANGEROUS_FILE");
    }

    @Test
    void scriptLinksAreHighRisk() {
        assertThat(analyzer.analyze("javascript:alert(1)").getLevel()).isEqualTo(RiskLevel.HIGH_RISK);
    }

    @Test
    void upiPaymentWithRefundLureIsHighRisk() {
        AnalysisResult r = analyzer.analyze("upi://pay?pa=refund.desk@ybl&pn=Amazon%20Refund%20Cashback&am=4999");
        assertThat(r.getCodes()).contains("UPI_PAYMENT", "UPI_AMOUNT", "UPI_LURE");
        assertThat(r.getLevel()).isEqualTo(RiskLevel.HIGH_RISK);
    }

    @Test
    void ordinaryWordsAreNotTreatedAsBrands() {
        assertThat(analyzer.analyze("https://finance.example.com/").getCodes()).doesNotContain("LOOKALIKE_DOMAIN");
        assertThat(analyzer.analyze("https://tomato-farm.com/").getCodes()).doesNotContain("LOOKALIKE_DOMAIN");
    }

    @Test
    void scoreIsAlwaysBetweenZeroAndHundred() {
        AnalysisResult r = analyzer.analyze(
                "http://paypa1.com.secure-login-verify-account.update.xyz:8080/webscr//login.exe?redirect=http://x");
        assertThat(r.getScore()).isBetween(0, 100);
    }

    @Test
    void emptyInputIsRejected() {
        assertThatThrownBy(() -> analyzer.analyze("   ")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> analyzer.analyze("http://")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void parserSplitsUrlCorrectly() {
        ParsedUrl p = UrlParser.parse("https://user@Sub.Example.co.in:8443/a/b?x=1#top");
        assertThat(p.scheme()).isEqualTo("https");
        assertThat(p.userInfo()).isEqualTo("user");
        assertThat(p.host()).isEqualTo("sub.example.co.in");
        assertThat(p.port()).isEqualTo(8443);
        assertThat(p.path()).isEqualTo("/a/b");
        assertThat(p.query()).isEqualTo("x=1");
        assertThat(p.fragment()).isEqualTo("top");
        assertThat(DomainUtils.registeredDomain(p.host())).isEqualTo("example.co.in");
    }
}
