package com.shemhazaicraft.helloauth.admin.metrics.dto;

import java.time.LocalDate;
import java.util.List;

public record MetricsOverviewResponse(
        long totalUsers,
        long activeUsers,
        long totalClients,
        long totalScopes,
        long activeSessions,
        long activeUsersLast24h,
        long loginsFailedLast24h,
        List<LockedAccount> lockedAccounts,
        List<DailyCount> loginsPerDay,
        List<MonthlyCount> newUsersPerMonth,
        List<ClientActivity> topClients
) {

    /** One calendar day of login activity (zero-filled, oldest first). */
    public record DailyCount(LocalDate date, long count) {}

    /** One month of user signups, formatted YYYY-MM (zero-filled, oldest first). */
    public record MonthlyCount(String month, long count) {}

    /** Grant volume per registered client, busiest first. */
    public record ClientActivity(String clientName, long grants) {}

    /**
     * Username currently locked by the brute-force policy. unlockedAt is an
     * estimate: the lock ages out once the last counting failure leaves the
     * sliding window.
     */
    public record LockedAccount(
            String username,
            long failedAttempts,
            java.time.Instant lastFailureAt,
            java.time.Instant unlockedAt
    ) {}
}
