package com.phishshield.repository;

import com.phishshield.model.Finding;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface FindingRepository extends JpaRepository<Finding, Long> {

    /** Most frequently triggered warning signs for one user: [code, title, count]. */
    @Query("select f.code, max(f.title), count(f) from Finding f "
            + "where f.scan.user.id = :userId and f.points > 0 "
            + "group by f.code order by count(f) desc")
    List<Object[]> topRulesForUser(@Param("userId") Long userId, Pageable pageable);

    /** Most frequently triggered warning signs across all users: [code, title, count]. */
    @Query("select f.code, max(f.title), count(f) from Finding f "
            + "where f.points > 0 group by f.code order by count(f) desc")
    List<Object[]> topRules(Pageable pageable);
}
