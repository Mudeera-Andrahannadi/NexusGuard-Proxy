package com.demo.netguard.security;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Per-client rate limit with automatic, temporary blocking. Thread-safe.
 *
 * <p>A client may open {@code maxRequests} connections in any {@code windowMillis} span.
 * The next one blocks that client for {@code blockMillis}; blocks lift on their own.
 * State is per source IP and only grows with the number of distinct clients, which the
 * proxy's allowlist already bounds.
 */
public final class ClientGuard {
    /** Result of one {@link #check}. */
    public enum Verdict {
        ALLOWED,
        /** This request pushed the client over the limit; report the block once. */
        JUST_BLOCKED,
        /** The client is already blocked; refuse quietly. */
        BLOCKED
    }

    private static final class Entry {
        final Deque<Long> hits = new ArrayDeque<>();
        long blockedUntil;
    }

    private final int maxRequests;
    private final long windowMillis;
    private final long blockMillis;
    private final LongSupplier clockMillis;
    private final Map<String, Entry> clients = new HashMap<>();

    /** Creates a limiter using the system's monotonic clock.
     * @param maxRequests maximum allowed connections for one client in the time window
     * @param windowMillis rolling rate-limit window in milliseconds
     * @param blockMillis temporary block duration after the limit is exceeded
     */
    public ClientGuard(int maxRequests, long windowMillis, long blockMillis) {
        this(maxRequests, windowMillis, blockMillis, () -> System.nanoTime() / 1_000_000);
    }

    /** Creates a limiter using an injected monotonic time source.
     * @param maxRequests maximum allowed source-IP connections per window
     * @param windowMillis rolling connection-count window in milliseconds
     * @param blockMillis time a client IP remains blocked after exceeding the limit
     * @param clockMillis supplier of current monotonic milliseconds for expiry checks
     */
    ClientGuard(int maxRequests, long windowMillis, long blockMillis, LongSupplier clockMillis) {
        if (maxRequests < 1 || windowMillis < 1 || blockMillis < 1)
            throw new IllegalArgumentException("Limit, window and block time must all be positive");
        this.maxRequests = maxRequests;
        this.windowMillis = windowMillis;
        this.blockMillis = blockMillis;
        this.clockMillis = clockMillis;
    }

    /** Clients blocked right now, mapped to the milliseconds left on each block. A snapshot. */
    public synchronized Map<String, Long> blocked() {
        long now = clockMillis.getAsLong();
        Map<String, Long> result = new HashMap<>();
        clients.forEach((ip, entry) -> { if (now < entry.blockedUntil) result.put(ip, entry.blockedUntil - now); });
        return result;
    }

    /** Counts one attempted connection and decides whether its source IP may proceed.
     * @param clientIp source IP read from the accepted proxy socket
     * @return ALLOWED, JUST_BLOCKED for the first over-limit request, or BLOCKED while blocked
     */
    public synchronized Verdict check(String clientIp) {
        long now = clockMillis.getAsLong();
        Entry entry = clients.computeIfAbsent(clientIp, ip -> new Entry());
        if (now < entry.blockedUntil) return Verdict.BLOCKED;
        while (!entry.hits.isEmpty() && now - entry.hits.peekFirst() >= windowMillis) entry.hits.pollFirst();
        entry.hits.addLast(now);
        if (entry.hits.size() <= maxRequests) return Verdict.ALLOWED;
        entry.hits.clear();
        entry.blockedUntil = now + blockMillis;
        return Verdict.JUST_BLOCKED;
    }
}
