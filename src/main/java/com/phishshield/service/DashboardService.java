package com.phishshield.service;

import com.phishshield.dto.AdminOverview;
import com.phishshield.dto.DashboardResponse;
import com.phishshield.dto.DayStat;
import com.phishshield.dto.RuleStat;
import com.phishshield.dto.ScanSummary;
import com.phishshield.dto.UserStat;
import com.phishshield.model.QuizAttempt;
import com.phishshield.model.RiskLevel;
import com.phishshield.model.Scan;
import com.phishshield.model.ScanType;
import com.phishshield.repository.FindingRepository;
import com.phishshield.repository.QuizAttemptRepository;
import com.phishshield.repository.ScanRepository;
import com.phishshield.repository.UserRepository;
import com.phishshield.security.AuthUser;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Statistics for the user dashboard and the admin dashboard. */
@Service
public class DashboardService {

    private static final DateTimeFormatter DAY_LABEL = DateTimeFormatter.ofPattern("EEE d", Locale.ENGLISH);

    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final QuizAttemptRepository quizAttemptRepository;
    private final UserRepository userRepository;

    public DashboardService(ScanRepository scanRepository, FindingRepository findingRepository,
                            QuizAttemptRepository quizAttemptRepository, UserRepository userRepository) {
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.quizAttemptRepository = quizAttemptRepository;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public DashboardResponse forUser(AuthUser user) {
        Long id = user.id();
        LocalDate firstDay = LocalDate.now().minusDays(6);
        List<Scan> lastWeek = scanRepository.findByUserIdAndCreatedAtGreaterThanEqual(id, firstDay.atStartOfDay());

        List<QuizAttempt> attempts = quizAttemptRepository.findTop20ByUserIdOrderByCreatedAtDesc(id);
        Integer best = attempts.stream().map(QuizAttempt::getPercent).max(Integer::compare).orElse(null);
        Integer last = attempts.isEmpty() ? null : attempts.get(0).getPercent();

        return new DashboardResponse(
                scanRepository.countByUserId(id),
                scanRepository.countByUserIdAndType(id, ScanType.URL),
                scanRepository.countByUserIdAndType(id, ScanType.EMAIL),
                scanRepository.countByUserIdAndType(id, ScanType.QR),
                scanRepository.countByUserIdAndRiskLevel(id, RiskLevel.SAFE),
                scanRepository.countByUserIdAndRiskLevel(id, RiskLevel.SUSPICIOUS),
                scanRepository.countByUserIdAndRiskLevel(id, RiskLevel.HIGH_RISK),
                weekly(lastWeek, firstDay),
                scanRepository.findTop5ByUserIdOrderByCreatedAtDesc(id).stream()
                        .map(s -> ScanSummary.from(s, user.username())).toList(),
                toRuleStats(findingRepository.topRulesForUser(id, PageRequest.of(0, 5))),
                quizAttemptRepository.countByUserId(id),
                best,
                last);
    }

    @Transactional(readOnly = true)
    public AdminOverview adminOverview() {
        LocalDate firstDay = LocalDate.now().minusDays(6);
        List<Scan> lastWeek = scanRepository.findByCreatedAtGreaterThanEqual(firstDay.atStartOfDay());

        Map<Long, Long> scansPerUser = new HashMap<>();
        for (Object[] row : scanRepository.countScansPerUser()) {
            scansPerUser.put((Long) row[0], ((Number) row[1]).longValue());
        }
        List<UserStat> userStats = userRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(u -> new UserStat(u.getId(), u.getUsername(), u.getFullName(), u.getRole().name(),
                        scansPerUser.getOrDefault(u.getId(), 0L), u.getCreatedAt()))
                .toList();

        return new AdminOverview(
                userRepository.count(),
                scanRepository.count(),
                scanRepository.countByType(ScanType.URL),
                scanRepository.countByType(ScanType.EMAIL),
                scanRepository.countByType(ScanType.QR),
                scanRepository.countByRiskLevel(RiskLevel.SAFE),
                scanRepository.countByRiskLevel(RiskLevel.SUSPICIOUS),
                scanRepository.countByRiskLevel(RiskLevel.HIGH_RISK),
                weekly(lastWeek, firstDay),
                toRuleStats(findingRepository.topRules(PageRequest.of(0, 8))),
                userStats,
                scanRepository.findTop10ByOrderByCreatedAtDesc().stream()
                        .map(s -> ScanSummary.from(s, s.getUser().getUsername())).toList());
    }

    /** Counts scans per day and risk level for the 7 days starting at firstDay. */
    static List<DayStat> weekly(List<Scan> scans, LocalDate firstDay) {
        List<DayStat> days = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            LocalDate day = firstDay.plusDays(i);
            long safe = 0;
            long suspicious = 0;
            long high = 0;
            for (Scan s : scans) {
                if (!s.getCreatedAt().toLocalDate().equals(day)) {
                    continue;
                }
                switch (s.getRiskLevel()) {
                    case SAFE -> safe++;
                    case SUSPICIOUS -> suspicious++;
                    case HIGH_RISK -> high++;
                }
            }
            days.add(new DayStat(day.toString(), day.format(DAY_LABEL), safe, suspicious, high));
        }
        return days;
    }

    private static List<RuleStat> toRuleStats(List<Object[]> rows) {
        return rows.stream()
                .map(r -> new RuleStat((String) r[0], (String) r[1], ((Number) r[2]).longValue()))
                .toList();
    }
}
