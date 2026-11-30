package com.shemhazaicraft.helloauth.admin.metrics;

import com.shemhazaicraft.helloauth.admin.metrics.dto.MetricsOverviewResponse;
import com.shemhazaicraft.helloauth.admin.metrics.dto.MetricsOverviewResponse.ClientActivity;
import com.shemhazaicraft.helloauth.admin.metrics.dto.MetricsOverviewResponse.DailyCount;
import com.shemhazaicraft.helloauth.admin.metrics.dto.MetricsOverviewResponse.LockedAccount;
import com.shemhazaicraft.helloauth.admin.metrics.dto.MetricsOverviewResponse.MonthlyCount;
import com.shemhazaicraft.helloauth.audit.AuditLogRepository;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.security.LoginLockoutProperties;
import com.shemhazaicraft.helloauth.security.LoginLockoutService;
import com.shemhazaicraft.helloauth.scope.ScopeCatalogRepository;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.YearMonth;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Read-only admin metrics. Activity numbers come from the
 * oauth2_authorization table maintained by JdbcOAuth2AuthorizationService:
 * one row per authorization grant, so each authorization_code_issued_at
 * is one interactive login via the authorization-code flow.
 */
@Service
public class AdminMetricsService {

    private static final int LOGIN_SERIES_DAYS = 30;
    private static final int SIGNUP_SERIES_MONTHS = 12;
    private static final DateTimeFormatter MONTH_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM");

    private final JdbcTemplate jdbcTemplate;
    private final UserRepository userRepository;
    private final ScopeCatalogRepository scopeCatalogRepository;
    private final AuditLogRepository auditLogRepository;
    private final LoginLockoutProperties lockoutProperties;

    public AdminMetricsService(
            JdbcTemplate jdbcTemplate,
            UserRepository userRepository,
            ScopeCatalogRepository scopeCatalogRepository,
            AuditLogRepository auditLogRepository,
            LoginLockoutProperties lockoutProperties
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.userRepository = userRepository;
        this.scopeCatalogRepository = scopeCatalogRepository;
        this.auditLogRepository = auditLogRepository;
        this.lockoutProperties = lockoutProperties;
    }

    @Transactional(readOnly = true)
    public MetricsOverviewResponse overview() {

        long totalUsers = userRepository.count();
        long activeUsers = userRepository.countByEnabledTrue();
        long totalScopes = scopeCatalogRepository.count();

        Long totalClients = jdbcTemplate.queryForObject(
                "select count(*) from oauth2_registered_client",
                Long.class);

        Long activeSessions = jdbcTemplate.queryForObject(
                """
                select count(*)
                from oauth2_authorization
                where (access_token_value is not null
                       and access_token_expires_at > CURRENT_TIMESTAMP)
                   or (refresh_token_value is not null
                       and refresh_token_expires_at > CURRENT_TIMESTAMP)
                """,
                Long.class);

        Long activeUsersLast24h = jdbcTemplate.queryForObject(
                """
                select count(distinct principal_name)
                from oauth2_authorization
                where authorization_code_issued_at >= CURRENT_TIMESTAMP - interval '24 hours'
                """,
                Long.class);

        long loginsFailedLast24h = auditLogRepository.countByEventTypeAndOccurredAtAfter(
                AuditService.LOGIN_FAILURE,
                java.time.Instant.now().minus(java.time.Duration.ofHours(24)));

        List<LockedAccount> lockedAccounts;
        if (lockoutProperties.enabled()) {
            java.time.Instant windowStart =
                    java.time.Instant.now().minus(lockoutProperties.window());
            lockedAccounts = auditLogRepository.findLockedAccounts(
                            AuditService.LOGIN_FAILURE,
                            LoginLockoutService.LOCKED_DETAIL,
                            windowStart,
                            lockoutProperties.maxAttempts())
                    .stream()
                    .map(row -> new LockedAccount(
                            row.getUsername(),
                            row.getFailedAttempts(),
                            row.getLastFailureAt(),
                            row.getLastFailureAt().plus(lockoutProperties.window())))
                    .toList();
        } else {
            lockedAccounts = List.of();
        }

        LocalDate today = LocalDate.now();
        LocalDate seriesStart = today.minusDays(LOGIN_SERIES_DAYS - 1L);

        Map<LocalDate, Long> loginsByDay = new LinkedHashMap<>();
        jdbcTemplate.query(
                """
                select authorization_code_issued_at::date as day,
                       count(*) as logins
                from oauth2_authorization
                where authorization_code_issued_at is not null
                  and authorization_code_issued_at::date >= ?
                group by 1
                """,
                rs -> {
                    loginsByDay.put(
                            rs.getObject("day", LocalDate.class),
                            rs.getLong("logins"));
                },
                java.sql.Date.valueOf(seriesStart));

        List<DailyCount> loginsPerDay = new ArrayList<>(LOGIN_SERIES_DAYS);
        for (int i = 0; i < LOGIN_SERIES_DAYS; i++) {
            LocalDate day = seriesStart.plusDays(i);
            loginsPerDay.add(new DailyCount(
                    day, loginsByDay.getOrDefault(day, 0L)));
        }

        YearMonth currentMonth = YearMonth.from(today);
        YearMonth signupSeriesStart = currentMonth.minusMonths(SIGNUP_SERIES_MONTHS - 1L);

        Map<YearMonth, Long> signupsByMonth = new LinkedHashMap<>();
        jdbcTemplate.query(
                """
                select date_trunc('month', created_at)::date as month,
                       count(*) as signups
                from users
                where created_at >= ?
                group by 1
                """,
                rs -> {
                    signupsByMonth.put(
                            YearMonth.from(
                                    rs.getObject("month", LocalDate.class)),
                            rs.getLong("signups"));
                },
                java.sql.Date.valueOf(signupSeriesStart.atDay(1)));

        List<MonthlyCount> newUsersPerMonth = new ArrayList<>(SIGNUP_SERIES_MONTHS);
        for (int i = 0; i < SIGNUP_SERIES_MONTHS; i++) {
            YearMonth month = signupSeriesStart.plusMonths(i);
            newUsersPerMonth.add(new MonthlyCount(
                    month.format(MONTH_FORMAT),
                    signupsByMonth.getOrDefault(month, 0L)));
        }

        List<ClientActivity> topClients = jdbcTemplate.query(
                """
                select c.client_name as client_name,
                       count(a.id) as grants
                from oauth2_registered_client c
                join oauth2_authorization a
                  on a.registered_client_id = c.id
                where a.authorization_code_issued_at >=
                      CURRENT_TIMESTAMP - interval '30 days'
                group by c.id, c.client_name
                order by grants desc, c.client_name asc
                limit 5
                """,
                (rs, rowNum) -> new ClientActivity(
                        rs.getString("client_name"),
                        rs.getLong("grants")));

        return new MetricsOverviewResponse(
                totalUsers,
                activeUsers,
                totalClients == null ? 0 : totalClients,
                totalScopes,
                activeSessions == null ? 0 : activeSessions,
                activeUsersLast24h == null ? 0 : activeUsersLast24h,
                loginsFailedLast24h,
                lockedAccounts,
                loginsPerDay,
                newUsersPerMonth,
                topClients);
    }
}
