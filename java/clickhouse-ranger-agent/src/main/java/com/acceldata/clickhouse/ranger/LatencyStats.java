package com.acceldata.clickhouse.ranger;

import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * TEMPORARY latency instrumentation. Off unless the JVM is started with -Dagent.timing=true; with the flag off every
 * hook is a branch on a static final boolean (folded away by the JIT) and nothing is recorded.
 *
 * It only measures. It does not change decisions, audit content, the protocol or the threading.
 *
 * Per request, each IPC worker thread (one per connection, so one request at a time) collects the segment times in a
 * thread-local context. When the response has been flushed, the context is added to shared lock-free histograms keyed
 * by "command resource" (e.g. "CHECKB system.one"). Every agent.timing.every requests (default 5000) one thread prints
 * a summary to System.err (the ClickHouse supervisor forwards it to clickhouse-server.log) and resets the histograms.
 * Recording happens after the flush, so it is not part of the measured total.
 *
 * Segments (nanoseconds, summed over all columns / privileges of a request where they repeat):
 *   TOTAL       request line available -> response flushed
 *   LINE_READ   first byte of the line -> end of line (idle waiting before the first byte is excluded; it is before TOTAL)
 *   PARSE       split and field parsing
 *   VERSION     checker.getPolicyVersion() calls (only the CHECKB path always makes them)
 *   MAPPING     privilege mapping + resource building (PrivilegeMapper)
 *   GROUPS      group resolution (ClickHouseAuthorizer.resolveGroups)
 *   PLUGIN      plugin.isAccessAllowed, minus the audit time spent inside it
 *   AUDIT       audit event creation + hand-off to the audit queue (= AUDIT_CREATE + AUDIT_PUT)
 *   WRITE       response encode, write and flush
 *   UNATTRIBUTED = TOTAL - (PARSE + VERSION + MAPPING + GROUPS + PLUGIN + AUDIT + WRITE): handler glue, building the
 *                  Ranger request objects, anything not covered above.
 */
final class LatencyStats {
    static final boolean ENABLED = Boolean.getBoolean("agent.timing");
    static final int REPORT_EVERY = Math.max(1, Integer.getInteger("agent.timing.every", 5000));

    static final int TOTAL = 0;
    static final int LINE_READ = 1;
    static final int PARSE = 2;
    static final int VERSION = 3;
    static final int MAPPING = 4;
    static final int GROUPS = 5;
    static final int PLUGIN = 6;
    static final int AUDIT = 7;
    static final int AUDIT_CREATE = 8;
    static final int AUDIT_PUT = 9;
    static final int WRITE = 10;
    static final int UNATTRIBUTED = 11;
    static final int COLUMNS = 12;   // not a time: number of columns in the request
    static final int N = 13;

    private static final String[] NAMES = {
        "1 total", "2 line read", "3 split+parse", "  policy version", "4 mapping+resource", "5 groups",
        "6 plugin (no audit)", "7 audit", "    7a event creation", "    7b queue hand-off", "8 encode+write+flush",
        "total - sum(segments)", "columns (count)"
    };
    private static final int MAX_KEYS = 64;

    /** Per-thread scratch for the request being handled. */
    static final class Ctx {
        final long[] seg = new long[N];
        long firstByte;
        long lineEnd;
        long totalStart;
        long pluginAuditBase;
        String command = "OTHER";
        String key = "OTHER";
    }

    private static final ThreadLocal<Ctx> CTX = ThreadLocal.withInitial(Ctx::new);
    private static final Map<String, Hist[]> STATS = new ConcurrentHashMap<>();
    private static final AtomicLong REQUESTS = new AtomicLong();
    private static final AtomicBoolean REPORTING = new AtomicBoolean();
    private static volatile long windowStartNs = System.nanoTime();

    private LatencyStats() { }

    /** Current time if enabled, 0 otherwise (so call sites need no extra branch). */
    static long now() {
        return ENABLED ? System.nanoTime() : 0L;
    }

    /** Adds (now - startNs) to a segment of the current request. */
    static void since(int segment, long startNs) {
        if (!ENABLED) return;
        CTX.get().seg[segment] += System.nanoTime() - startNs;
    }

    // --- line read (IpcServer.readLine) ---

    static void firstByte() {
        if (ENABLED) CTX.get().firstByte = System.nanoTime();
    }

    static void lineEnd() {
        if (ENABLED) CTX.get().lineEnd = System.nanoTime();
    }

    // --- request life cycle (IpcServer.serve) ---

    /** The request line is available: start a new request. */
    static void requestStart() {
        if (!ENABLED) return;
        Ctx c = CTX.get();
        Arrays.fill(c.seg, 0L);
        c.command = "OTHER";
        c.key = "OTHER";
        c.seg[LINE_READ] = Math.max(0L, c.lineEnd - c.firstByte);
        c.totalStart = System.nanoTime();
    }

    /** RequestHandler: the command word, right after the split. */
    static void command(String name) {
        if (!ENABLED) return;
        Ctx c = CTX.get();
        switch (name) {
            case "PING": case "CHECK": case "CHECKB": case "REFRESH":
                c.command = name;
                break;
            default:
                c.command = "OTHER";
        }
        c.key = c.command;
    }

    /** RequestHandler: parsing is done; the resource names the histogram key for CHECK / CHECKB. */
    static void parsed(String database, String table, int columns) {
        if (!ENABLED) return;
        Ctx c = CTX.get();
        c.seg[PARSE] = System.nanoTime() - c.totalStart;
        c.seg[COLUMNS] = columns;
        if (c.command.startsWith("CHECK")) {
            c.key = c.command + " " + (database == null ? "-" : database) + "." + (table == null ? "-" : table);
        }
    }

    // --- plugin and audit (ClickHouseAuthorizer, TimedAuditHandler) ---

    static long pluginStart() {
        if (!ENABLED) return 0L;
        Ctx c = CTX.get();
        c.pluginAuditBase = c.seg[AUDIT_CREATE] + c.seg[AUDIT_PUT];
        return System.nanoTime();
    }

    static void pluginEnd(long startNs) {
        if (!ENABLED) return;
        Ctx c = CTX.get();
        long wall = System.nanoTime() - startNs;
        long audit = c.seg[AUDIT_CREATE] + c.seg[AUDIT_PUT] - c.pluginAuditBase;
        c.seg[PLUGIN] += Math.max(0L, wall - audit);
    }

    /** The response has been flushed: close the request and record it. */
    static void requestEnd(long writeStartNs) {
        if (!ENABLED) return;
        long end = System.nanoTime();
        Ctx c = CTX.get();
        long[] s = c.seg;
        s[WRITE] = end - writeStartNs;
        s[TOTAL] = end - c.totalStart;
        s[AUDIT] = s[AUDIT_CREATE] + s[AUDIT_PUT];
        s[UNATTRIBUTED] = Math.max(0L, s[TOTAL] - (s[PARSE] + s[VERSION] + s[MAPPING] + s[GROUPS] + s[PLUGIN] + s[AUDIT] + s[WRITE]));

        Hist[] h = STATS.get(c.key);
        if (h == null) {
            String k = STATS.size() >= MAX_KEYS ? "other (key limit)" : c.key;
            h = STATS.computeIfAbsent(k, x -> newHists());
        }
        for (int i = 0; i < N; i++) {
            if (i == AUDIT_CREATE || i == AUDIT_PUT) {
                if (s[AUDIT] == 0L) continue;   // keep the audit lines empty for requests that did not audit
            }
            h[i].record(s[i]);
        }

        if (REQUESTS.incrementAndGet() % REPORT_EVERY == 0 && REPORTING.compareAndSet(false, true)) {
            try {
                report();
            } finally {
                REPORTING.set(false);
            }
        }
    }

    // --- report ---

    private static Hist[] newHists() {
        Hist[] h = new Hist[N];
        for (int i = 0; i < N; i++) h[i] = new Hist();
        return h;
    }

    private static void report() {
        long now = System.nanoTime();
        double seconds = (now - windowStartNs) / 1e9;
        windowStartNs = now;

        StringBuilder sb = new StringBuilder(4096);
        sb.append("[agent-timing] window of ").append(REPORT_EVERY).append(" requests, ")
          .append(String.format("%.1f", seconds)).append(" s. Times in microseconds; p50/p99 are histogram bucket "
              + "midpoints (about 3% resolution).\n");
        for (Map.Entry<String, Hist[]> e : STATS.entrySet()) {
            Hist[] h = e.getValue();
            long n = h[TOTAL].count();
            if (n == 0) continue;
            sb.append("[agent-timing] ").append(e.getKey()).append("  requests=").append(n).append('\n');
            sb.append(String.format("[agent-timing]   %-24s %8s %9s %9s %9s%n", "segment", "count", "avg", "p50", "p99"));
            for (int i = 0; i < N; i++) {
                long cnt = h[i].count();
                if (cnt == 0) continue;
                boolean plain = i == COLUMNS;
                sb.append(String.format("[agent-timing]   %-24s %8d %9s %9s %9s%n", NAMES[i], cnt,
                    fmt(h[i].avg(), plain), fmt(h[i].percentile(0.50), plain), fmt(h[i].percentile(0.99), plain)));
            }
        }
        for (Hist[] h : STATS.values()) {
            for (Hist x : h) x.reset();
        }
        System.err.print(sb);
        System.err.flush();
    }

    private static String fmt(double ns, boolean plain) {
        return plain ? String.format("%.1f", ns) : String.format("%.1f", ns / 1000.0);
    }

    /**
     * Lock-free log-linear histogram of non-negative longs: exact below 64, then 32 sub-buckets per power of two
     * (about 3% resolution), up to 2^41. Increments are atomic; reset is not atomic with concurrent recording, which is
     * fine for a diagnostic.
     */
    static final class Hist {
        private static final int SUB_BITS = 5;
        private static final int SUB = 1 << SUB_BITS;       // 32
        private static final int MAX_MSB = 40;
        private static final int SIZE = 2 * SUB + (MAX_MSB - SUB_BITS) * SUB;

        private final AtomicLongArray buckets = new AtomicLongArray(SIZE);
        private final AtomicLong count = new AtomicLong();
        private final AtomicLong sum = new AtomicLong();

        void record(long v) {
            if (v < 0) v = 0;
            count.incrementAndGet();
            sum.addAndGet(v);
            buckets.incrementAndGet(index(v));
        }

        long count() { return count.get(); }

        double avg() {
            long c = count.get();
            return c == 0 ? 0.0 : (double) sum.get() / c;
        }

        double percentile(double p) {
            long total = 0;
            for (int i = 0; i < SIZE; i++) total += buckets.get(i);
            if (total == 0) return 0.0;
            long target = (long) Math.ceil(p * total);
            long acc = 0;
            for (int i = 0; i < SIZE; i++) {
                acc += buckets.get(i);
                if (acc >= target) return midpoint(i);
            }
            return midpoint(SIZE - 1);
        }

        void reset() {
            for (int i = 0; i < SIZE; i++) buckets.set(i, 0);
            count.set(0);
            sum.set(0);
        }

        static int index(long v) {
            if (v < 2 * SUB) return (int) v;
            int msb = 63 - Long.numberOfLeadingZeros(v);
            if (msb > MAX_MSB) return SIZE - 1;
            int shift = msb - SUB_BITS;
            int sub = (int) (v >> shift) - SUB;
            return 2 * SUB + (msb - SUB_BITS - 1) * SUB + sub;
        }

        static double midpoint(int idx) {
            if (idx < 2 * SUB) return idx;
            int k = idx - 2 * SUB;
            int msb = k / SUB + SUB_BITS + 1;
            int sub = k % SUB;
            int shift = msb - SUB_BITS;
            long lower = (long) (SUB + sub) << shift;
            return lower + (1L << shift) / 2.0;
        }
    }
}
