package com.phishshield.service;

import com.phishshield.detection.AnalysisResult;
import com.phishshield.detection.EmailAnalyzer;
import com.phishshield.detection.EmailMessage;
import com.phishshield.detection.FindingResult;
import com.phishshield.detection.Recommendations;
import com.phishshield.detection.UrlAnalyzer;
import com.phishshield.dto.EmailScanRequest;
import com.phishshield.dto.FindingDto;
import com.phishshield.dto.ScanResponse;
import com.phishshield.dto.ScanSummary;
import com.phishshield.exception.ApiException;
import com.phishshield.model.Finding;
import com.phishshield.model.RiskLevel;
import com.phishshield.model.Scan;
import com.phishshield.model.ScanType;
import com.phishshield.model.User;
import com.phishshield.repository.ScanRepository;
import com.phishshield.repository.UserRepository;
import com.phishshield.security.AuthUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Runs the detection engines, saves every scan and builds reports. */
@Service
public class ScanService {

    /** A web link, payment link (upi://) or script link - but not Wi-Fi or contact-card QR codes. */
    private static final Pattern LOOKS_LIKE_LINK = Pattern.compile(
            "(?i)^([a-z][a-z0-9+.\\-]*://\\S+|(javascript|data|vbscript|mailto|tel|sms|intent):\\S+|www\\.\\S+"
                    + "|([a-z0-9-]+\\.)+[a-z]{2,}(:\\d+)?([/?#]\\S*)?)$");
    private static final Pattern LINK_IN_TEXT = Pattern.compile("(?i)\\b(https?://\\S+|www\\.\\S+)");
    private static final DateTimeFormatter REPORT_DATE = DateTimeFormatter.ofPattern("dd MMM yyyy, HH:mm", Locale.ENGLISH);

    private final ScanRepository scanRepository;
    private final UserRepository userRepository;
    private final UrlAnalyzer urlAnalyzer;
    private final EmailAnalyzer emailAnalyzer;
    private final QrCodeService qrCodeService;

    public ScanService(ScanRepository scanRepository, UserRepository userRepository, UrlAnalyzer urlAnalyzer,
                       EmailAnalyzer emailAnalyzer, QrCodeService qrCodeService) {
        this.scanRepository = scanRepository;
        this.userRepository = userRepository;
        this.urlAnalyzer = urlAnalyzer;
        this.emailAnalyzer = emailAnalyzer;
        this.qrCodeService = qrCodeService;
    }

    // ------------------------------------------------------------------ scanning

    @Transactional
    public ScanResponse scanUrl(AuthUser user, String url) {
        String cleaned = url.strip();
        AnalysisResult result = urlAnalyzer.analyze(cleaned);
        return save(user, ScanType.URL, cleaned, cleaned, result);
    }

    @Transactional
    public ScanResponse scanEmail(AuthUser user, EmailScanRequest request) {
        EmailMessage email = EmailMessage.of(request.sender(), request.replyTo(), request.subject(), request.body());
        AnalysisResult result = emailAnalyzer.analyze(email);
        String target;
        if (email.subject() != null) {
            target = email.subject();
        } else if (email.sender() != null) {
            target = "Email from " + email.sender();
        } else {
            target = "Email without a subject";
        }
        return save(user, ScanType.EMAIL, target, email.asText(), result);
    }

    @Transactional
    public ScanResponse scanQr(AuthUser user, MultipartFile image) {
        String text = qrCodeService.decode(image);
        String decodedNote = "The QR code contains: " + shorten(text, 300);

        String link = null;
        if (LOOKS_LIKE_LINK.matcher(text).matches()) {
            link = text;
        } else {
            Matcher m = LINK_IN_TEXT.matcher(text);
            if (m.find()) {
                link = m.group(1);
            }
        }

        AnalysisResult result;
        if (link != null) {
            try {
                result = urlAnalyzer.analyze(link)
                        .withFinding(new FindingResult("QR_DECODED", "Read from a QR code", decodedNote, 0));
            } catch (IllegalArgumentException e) {
                result = textOnly(decodedNote);
            }
        } else {
            result = textOnly(decodedNote);
        }
        return save(user, ScanType.QR, text, text, result);
    }

    private static AnalysisResult textOnly(String decodedNote) {
        return new AnalysisResult(0, List.of(
                new FindingResult("QR_DECODED", "Read from a QR code", decodedNote, 0),
                new FindingResult("QR_TEXT_ONLY", "No link inside",
                        "This QR code holds plain text, not a web link or payment, so it cannot take you anywhere "
                                + "by itself. Still be careful if the text asks you to call or message someone.", 0)));
    }

    private ScanResponse save(AuthUser authUser, ScanType type, String target, String input, AnalysisResult result) {
        User user = userRepository.getReferenceById(authUser.id());
        Scan scan = new Scan(user, type, shorten(target, 500), input, result.getScore(), result.getLevel());
        for (FindingResult f : result.getFindings()) {
            scan.addFinding(new Finding(f.code(), shorten(f.title(), 150), shorten(f.detail(), 1000),
                    f.points(), f.severity()));
        }
        scanRepository.save(scan);
        return toResponse(scan, authUser.username());
    }

    // ------------------------------------------------------------------ history & reports

    @Transactional(readOnly = true)
    public List<ScanSummary> history(AuthUser user, String type, String level) {
        ScanType typeFilter = parseEnum(ScanType.class, type);
        RiskLevel levelFilter = parseEnum(RiskLevel.class, level);
        return scanRepository.findTop500ByUserIdOrderByCreatedAtDesc(user.id()).stream()
                .filter(s -> typeFilter == null || s.getType() == typeFilter)
                .filter(s -> levelFilter == null || s.getRiskLevel() == levelFilter)
                .map(s -> ScanSummary.from(s, user.username()))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<ScanSummary> allScans() {
        return scanRepository.findTop500ByOrderByCreatedAtDesc().stream()
                .map(s -> ScanSummary.from(s, s.getUser().getUsername()))
                .toList();
    }

    @Transactional(readOnly = true)
    public ScanResponse report(AuthUser user, Long id) {
        Scan scan = loadAccessible(user, id);
        return toResponse(scan, scan.getUser().getUsername());
    }

    @Transactional
    public void delete(AuthUser user, Long id) {
        Scan scan = loadAccessible(user, id);
        scanRepository.delete(scan);
    }

    /** A plain-text version of the report for downloading. */
    @Transactional(readOnly = true)
    public String textReport(AuthUser user, Long id) {
        ScanResponse r = report(user, id);
        String nl = System.lineSeparator();
        StringBuilder sb = new StringBuilder();
        sb.append("PHISHSHIELD SCAN REPORT").append(nl);
        sb.append("=======================").append(nl).append(nl);
        sb.append("Report ID   : #").append(r.id()).append(nl);
        sb.append("Scan type   : ").append(r.type()).append(nl);
        sb.append("Scanned by  : ").append(r.username()).append(nl);
        sb.append("Date        : ").append(r.createdAt().format(REPORT_DATE)).append(nl);
        sb.append("Risk score  : ").append(r.riskScore()).append("/100 (").append(r.riskLabel()).append(")")
                .append(nl).append(nl);

        sb.append("WHAT WAS CHECKED").append(nl).append("----------------").append(nl);
        sb.append(r.inputText()).append(nl).append(nl);

        sb.append("WARNING SIGNS").append(nl).append("-------------").append(nl);
        List<FindingDto> warnings = r.findings().stream().filter(f -> f.points() > 0).toList();
        if (warnings.isEmpty()) {
            sb.append("No warning signs were found.").append(nl);
        }
        for (FindingDto f : warnings) {
            sb.append(String.format("[+%d] %s%n      %s%n", f.points(), f.title(), f.detail()));
        }
        List<FindingDto> notes = r.findings().stream().filter(f -> f.points() == 0).toList();
        if (!notes.isEmpty()) {
            sb.append(nl).append("NOTES").append(nl).append("-----").append(nl);
            for (FindingDto f : notes) {
                sb.append("- ").append(f.title()).append(": ").append(f.detail()).append(nl);
            }
        }

        sb.append(nl).append("WHAT TO DO").append(nl).append("----------").append(nl);
        for (String tip : r.recommendations()) {
            sb.append("- ").append(tip).append(nl);
        }
        sb.append(nl).append("Note: this is a rule-based risk assessment, not definitive proof that something is ")
                .append("malicious or safe. The link itself was never opened.").append(nl);
        return sb.toString();
    }

    private Scan loadAccessible(AuthUser user, Long id) {
        Scan scan = scanRepository.findWithFindingsById(id)
                .orElseThrow(() -> ApiException.notFound("Scan not found."));
        if (!user.isAdmin() && !scan.getUser().getId().equals(user.id())) {
            throw ApiException.notFound("Scan not found.");
        }
        return scan;
    }

    private static ScanResponse toResponse(Scan scan, String username) {
        List<FindingDto> findings = scan.getFindings().stream().map(FindingDto::from).toList();
        Set<String> codes = scan.getFindings().stream().map(Finding::getCode).collect(Collectors.toSet());
        return new ScanResponse(
                scan.getId(),
                scan.getType().name(),
                scan.getTarget(),
                scan.getInputText(),
                scan.getRiskScore(),
                scan.getRiskLevel().name(),
                scan.getRiskLevel().getLabel(),
                findings,
                Recommendations.forResult(scan.getType(), scan.getRiskLevel(), codes),
                scan.getCreatedAt(),
                username);
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, String value) {
        if (value == null || value.isBlank() || value.equalsIgnoreCase("ALL")) {
            return null;
        }
        try {
            return Enum.valueOf(type, value.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("Unknown filter value: " + value);
        }
    }

    private static String shorten(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
