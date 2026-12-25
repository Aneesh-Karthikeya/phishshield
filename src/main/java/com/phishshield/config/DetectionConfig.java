package com.phishshield.config;

import com.phishshield.detection.EmailAnalyzer;
import com.phishshield.detection.UrlAnalyzer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Registers the detection engines and the password encoder as Spring beans.
 * (The detection package itself is plain Java so it can be unit-tested without Spring.)
 */
@Configuration
public class DetectionConfig {

    @Bean
    public UrlAnalyzer urlAnalyzer() {
        return new UrlAnalyzer();
    }

    @Bean
    public EmailAnalyzer emailAnalyzer(UrlAnalyzer urlAnalyzer) {
        return new EmailAnalyzer(urlAnalyzer);
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
