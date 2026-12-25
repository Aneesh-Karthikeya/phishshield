package com.phishshield.repository;

import com.phishshield.model.RiskLevel;
import com.phishshield.model.Scan;
import com.phishshield.model.ScanType;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface ScanRepository extends JpaRepository<Scan, Long> {

    // ---- one user's scans ----
    List<Scan> findTop500ByUserIdOrderByCreatedAtDesc(Long userId);

    List<Scan> findTop5ByUserIdOrderByCreatedAtDesc(Long userId);

    List<Scan> findByUserIdAndCreatedAtGreaterThanEqual(Long userId, LocalDateTime from);

    long countByUserId(Long userId);

    long countByUserIdAndType(Long userId, ScanType type);

    long countByUserIdAndRiskLevel(Long userId, RiskLevel riskLevel);

    // ---- all scans (admin) ----
    @EntityGraph(attributePaths = "user")
    List<Scan> findTop500ByOrderByCreatedAtDesc();

    @EntityGraph(attributePaths = "user")
    List<Scan> findTop10ByOrderByCreatedAtDesc();

    List<Scan> findByCreatedAtGreaterThanEqual(LocalDateTime from);

    long countByType(ScanType type);

    long countByRiskLevel(RiskLevel riskLevel);

    @Query("select s.user.id, count(s) from Scan s group by s.user.id")
    List<Object[]> countScansPerUser();

    // ---- single scan with everything needed for a report ----
    @EntityGraph(attributePaths = {"user", "findings"})
    Optional<Scan> findWithFindingsById(Long id);
}
