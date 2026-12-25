package com.phishshield;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.phishshield.service.QrCodeServiceTest.qrPng;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** End-to-end test of the REST API, running against an in-memory database. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PhishShieldApplicationTests {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper json;

    private MockHttpSession register(String username) throws Exception {
        MvcResult r = mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of(
                                "username", username, "fullName", "Test " + username, "password", "secret123"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value(username))
                .andExpect(jsonPath("$.role").value("USER"))
                .andReturn();
        return (MockHttpSession) r.getRequest().getSession(false);
    }

    private MockHttpSession login(String username, String password) throws Exception {
        MvcResult r = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("username", username, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) r.getRequest().getSession(false);
    }

    private JsonNode body(MvcResult r) throws Exception {
        return json.readTree(r.getResponse().getContentAsString());
    }

    @Test
    void apiRequiresLogin() throws Exception {
        mvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").exists());
        mvc.perform(post("/api/scan/url").contentType(MediaType.APPLICATION_JSON).content("{\"url\":\"x.com\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void wrongPasswordAndDuplicateUsernameAreRejected() throws Exception {
        register("dupe_user");
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"Dupe_User\",\"fullName\":\"X Y\",\"password\":\"secret123\"}"))
                .andExpect(status().isConflict());
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"dupe_user\",\"password\":\"wrong-one\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Incorrect username or password."));
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ab\",\"fullName\":\"X Y\",\"password\":\"secret123\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Username must be 3 to 30 characters long."));
    }

    @Test
    void fullScanningWorkflow() throws Exception {
        MockHttpSession alice = register("alice");

        // ---- URL scan
        MvcResult urlScan = mvc.perform(post("/api/scan/url").session(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"http://paypa1-security-login.example.com\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskLevel").value("HIGH_RISK"))
                .andExpect(jsonPath("$.type").value("URL"))
                .andExpect(jsonPath("$.findings[0].code").value("LOOKALIKE_DOMAIN"))
                .andReturn();
        long urlScanId = body(urlScan).get("id").asLong();
        assertThat(body(urlScan).get("recommendations").size()).isGreaterThan(0);

        // ---- validation
        mvc.perform(post("/api/scan/url").session(alice).contentType(MediaType.APPLICATION_JSON).content("{\"url\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Please enter a URL to check."));
        mvc.perform(post("/api/scan/url").session(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"http://\"}"))
                .andExpect(status().isBadRequest());

        // ---- email scan
        mvc.perform(post("/api/scan/email").session(alice).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of(
                                "sender", "\"Netflix Billing\" <billing@netflix-account-update.com>",
                                "subject", "Your membership is on hold",
                                "body", "Dear Customer, update your billing information within 24 hours or your "
                                        + "account will be suspended: http://netflix-account-update.com/billing"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.type").value("EMAIL"))
                .andExpect(jsonPath("$.target").value("Your membership is on hold"))
                .andExpect(jsonPath("$.riskLevel").value("HIGH_RISK"));

        // ---- QR code scan (UPI payment disguised as a refund)
        MockMultipartFile qr = new MockMultipartFile("file", "qr.png", "image/png",
                qrPng("upi://pay?pa=refund.desk@ybl&pn=Refund%20Desk&am=4999"));
        mvc.perform(multipart("/api/scan/qr").file(qr).session(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.type").value("QR"))
                .andExpect(jsonPath("$.riskLevel").value("HIGH_RISK"));

        // ---- history and filters
        mvc.perform(get("/api/scans").session(alice)).andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3));
        mvc.perform(get("/api/scans").param("type", "EMAIL").session(alice))
                .andExpect(jsonPath("$.length()").value(1));
        mvc.perform(get("/api/scans").param("level", "nonsense").session(alice))
                .andExpect(status().isBadRequest());

        // ---- report and download
        mvc.perform(get("/api/scans/" + urlScanId).session(alice)).andExpect(status().isOk())
                .andExpect(jsonPath("$.inputText").value("http://paypa1-security-login.example.com"))
                .andExpect(jsonPath("$.username").value("alice"));
        MvcResult download = mvc.perform(get("/api/scans/" + urlScanId + "/download").session(alice))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_PLAIN))
                .andReturn();
        assertThat(download.getResponse().getContentAsString()).contains("PHISHSHIELD SCAN REPORT", "Look-alike");
        assertThat(download.getResponse().getHeader("Content-Disposition")).contains("attachment");

        // ---- dashboard
        mvc.perform(get("/api/dashboard").session(alice)).andExpect(status().isOk())
                .andExpect(jsonPath("$.totalScans").value(3))
                .andExpect(jsonPath("$.urlScans").value(1))
                .andExpect(jsonPath("$.emailScans").value(1))
                .andExpect(jsonPath("$.qrScans").value(1))
                .andExpect(jsonPath("$.highRisk").value(3))
                .andExpect(jsonPath("$.weekly.length()").value(7))
                .andExpect(jsonPath("$.recent.length()").value(3))
                .andExpect(jsonPath("$.topRules").isArray());

        // ---- another user cannot see or delete Alice's scans
        MockHttpSession bob = register("bob");
        mvc.perform(get("/api/scans/" + urlScanId).session(bob)).andExpect(status().isNotFound());
        mvc.perform(delete("/api/scans/" + urlScanId).session(bob)).andExpect(status().isNotFound());
        mvc.perform(get("/api/scans").session(bob)).andExpect(jsonPath("$.length()").value(0));

        // ---- admin area: forbidden for users, allowed for the admin
        mvc.perform(get("/api/admin/overview").session(alice)).andExpect(status().isForbidden());
        MockHttpSession admin = login("admin", "Admin@123");
        mvc.perform(get("/api/admin/overview").session(admin)).andExpect(status().isOk())
                .andExpect(jsonPath("$.users").value(org.hamcrest.Matchers.greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.topRules").isArray());
        mvc.perform(get("/api/admin/scans").session(admin)).andExpect(status().isOk());
        mvc.perform(get("/api/scans/" + urlScanId).session(admin)).andExpect(status().isOk());

        // ---- delete
        mvc.perform(delete("/api/scans/" + urlScanId).session(alice)).andExpect(status().isNoContent());
        mvc.perform(get("/api/scans/" + urlScanId).session(alice)).andExpect(status().isNotFound());

        // ---- change password and log out
        mvc.perform(post("/api/auth/password").session(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"wrong\",\"newPassword\":\"another123\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/auth/password").session(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"secret123\",\"newPassword\":\"another123\"}"))
                .andExpect(status().isNoContent());
        mvc.perform(post("/api/auth/logout").session(alice)).andExpect(status().isNoContent());
        login("alice", "another123");
    }

    @Test
    void quizWorkflow() throws Exception {
        MockHttpSession carol = register("carol");
        MvcResult q = mvc.perform(get("/api/quiz/questions").session(carol))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(10))
                .andExpect(jsonPath("$[0].phishing").doesNotExist())
                .andReturn();

        List<Map<String, Object>> answers = new ArrayList<>();
        for (JsonNode node : body(q)) {
            answers.add(Map.of("questionId", node.get("id").asLong(), "answer", "PHISHING"));
        }
        mvc.perform(post("/api/quiz/submit").session(carol).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("answers", answers))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(10))
                .andExpect(jsonPath("$.results.length()").value(10))
                .andExpect(jsonPath("$.results[0].explanation").exists());

        mvc.perform(get("/api/quiz/attempts").session(carol)).andExpect(jsonPath("$.length()").value(1));
        mvc.perform(get("/api/dashboard").session(carol)).andExpect(jsonPath("$.quizAttempts").value(1));

        // invalid answers
        mvc.perform(post("/api/quiz/submit").session(carol).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"answers\":[{\"questionId\":1,\"answer\":\"MAYBE\"}]}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/quiz/submit").session(carol).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"answers\":[{\"questionId\":99999,\"answer\":\"PHISHING\"}]}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void staticPagesAreServed() throws Exception {
        for (String page : List.of("/", "/login.html", "/register.html", "/index.html", "/check-link.html",
                "/check-email.html", "/history.html", "/report.html", "/quiz.html", "/learn.html", "/admin.html",
                "/css/style.css", "/js/app.js", "/vendor/chart.umd.min.js")) {
            mvc.perform(get(page)).andExpect(status().isOk());
        }
    }
}
