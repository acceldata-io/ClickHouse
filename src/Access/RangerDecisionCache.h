#pragma once

#include <base/types.h>
#include <Common/Exception.h>
#include <Common/MemoryTrackerBlockerInThread.h>
#include <Common/logger_useful.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <functional>
#include <limits>
#include <list>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

namespace DB
{

/// Short-lived, bounded (LRU), thread-safe cache of Ranger decisions: key -> allow/deny.
///
/// STALENESS TRADE-OFF (why this is off by default). A hit is answered without asking the agent, so:
///  - a policy/role change reaches ClickHouse after at most `ttl_ms`, or earlier: whenever ANY later response from the
///    agent carries a newer policy version, the whole cache is dropped (see observeVersion());
///  - group membership is resolved by the agent (Hadoop group mapping, which has its own cache), so it is no fresher
///    than before;
///  - cache hits do not reach Ranger, so they produce NO Ranger audit event. Do not enable this where every access
///    must be audited.
/// `ttl_ms` is clamped to max_ttl_ms (30 s, the policy polling interval): a longer TTL would only add staleness on top
/// of the polling delay.
/// `max_entries` is clamped to max_max_entries (1M). Measured cost is about 180-410 bytes per entry (the key is stored
/// twice, in the LRU list and in the index): ~2.5 MB at the default 10000, ~0.2-0.4 GB at the clamp.
///
/// Memory: entries belong to the server, not to the query that inserts or evicts them, so all node allocations and frees
/// run under MemoryTrackerBlockerInThread (query/user trackers skipped; the global tracker still counts and enforces
/// max_server_memory_usage). put() and observeVersion() are best effort and never throw into the authorization check;
/// a failure only means the decision is not cached (counted, logged at most once per minute).
///
/// Correctness rules:
///  - only decisions the agent explicitly answered, together with the policy version they were made under, are cached;
///    errors, timeouts, malformed answers and decisions without a version are never cached;
///  - versions are dot-separated numbers that only grow (policies.tags.roles.userstore). A version older than the one
///    already seen (an out-of-order response) is ignored and its decision is not cached, so the cache never goes back
///    to an older policy. A newer version clears every entry;
///  - reset() (agent restarted) forgets the version as well.
class RangerDecisionCache
{
public:
    struct Config
    {
        bool enabled = false;
        UInt32 ttl_ms = 5000;
        size_t max_entries = 10000;
    };

    static constexpr UInt32 max_ttl_ms = 30000;
    static constexpr size_t max_max_entries = 1'000'000;

    using Clock = std::function<std::chrono::steady_clock::time_point()>;

    explicit RangerDecisionCache(const Config & config_, Clock clock_ = [] { return std::chrono::steady_clock::now(); })
        : enabled_(config_.enabled && config_.max_entries > 0 && config_.ttl_ms > 0)
        , ttl(std::chrono::milliseconds(std::min(config_.ttl_ms, max_ttl_ms)))
        , max_entries(std::min(config_.max_entries, max_max_entries))
        , clock(std::move(clock_))
    {
        auto logger = getLogger("RangerDecisionCache");
        if (!config_.enabled)
        {
            LOG_INFO(logger, "Ranger decision cache is disabled (ranger.decision_cache.enabled=false)");
            return;
        }
        if (config_.ttl_ms == 0 || config_.max_entries == 0)
        {
            LOG_WARNING(
                logger,
                "Ranger decision cache is enabled but disabled by its limits: ttl_ms={} max_entries={} (0 turns the cache off)",
                config_.ttl_ms,
                config_.max_entries);
            return;
        }
        if (config_.ttl_ms > max_ttl_ms)
            LOG_WARNING(
                logger,
                "ranger.decision_cache.ttl_ms={} is above the policy polling interval, clamped to {}",
                config_.ttl_ms,
                max_ttl_ms);
        if (config_.max_entries > max_max_entries)
            LOG_WARNING(
                logger, "ranger.decision_cache.max_entries={} is above the supported maximum, clamped to {}", config_.max_entries, max_max_entries);
        LOG_INFO(
            logger,
            "Ranger decision cache enabled: ttl_ms={} max_entries={}",
            std::min(config_.ttl_ms, max_ttl_ms),
            max_entries);
    }

    /// Cache nodes are freed under the blocker too (they were never charged to a query).
    ~RangerDecisionCache()
    {
        MemoryTrackerBlockerInThread blocker;
        entries.clear();
        index.clear();
    }

    bool enabled() const { return enabled_; }

    static String makeKey(
        const String & user, const String & privileges, const String & database, const String & table, const String & column, const String & parameter)
    {
        /// Fields never contain a tab (RangerClient::sanitizeField), so it is a safe separator.
        String key;
        key.reserve(user.size() + privileges.size() + database.size() + table.size() + column.size() + parameter.size() + 5);
        key += user;
        key += '\t';
        key += privileges;
        key += '\t';
        key += database;
        key += '\t';
        key += table;
        key += '\t';
        key += column;
        key += '\t';
        key += parameter;
        return key;
    }

    /// nullopt = miss (absent, expired, or made under an older version).
    std::optional<bool> get(const String & key)
    {
        if (!enabled_)
            return std::nullopt;
        std::lock_guard lock(mutex);
        auto it = index.find(key);
        if (it == index.end())
            return std::nullopt;
        if (clock() >= it->second->expires_at)
        {
            MemoryTrackerBlockerInThread blocker;   /// the node was never charged to a query, do not un-charge this one
            entries.erase(it->second);
            index.erase(it);
            return std::nullopt;
        }
        entries.splice(entries.begin(), entries, it->second);   // most recently used first
        return it->second->allowed;
    }

    /// Stores a decision made under `version`. Returns false (nothing stored) if the version is unusable or older than
    /// the newest one seen, or if storing failed (memory): caching is best effort and never throws. A newer version
    /// first clears the cache.
    bool put(const String & key, bool allowed, const String & version) noexcept
    {
        if (!enabled_)
            return false;
        MemoryTrackerBlockerInThread blocker;   /// all node allocations and frees below are server memory, not the query's
        try
        {
            std::lock_guard lock(mutex);
            if (!observeLocked(version))
                return false;

            auto it = index.find(key);
            if (it != index.end())
            {
                it->second->allowed = allowed;
                it->second->expires_at = clock() + ttl;
                entries.splice(entries.begin(), entries, it->second);
                return true;
            }

            entries.push_front(Entry{key, allowed, clock() + ttl});
            try
            {
                index.emplace(key, entries.begin());
            }
            catch (...)
            {
                entries.pop_front();   /// never leave a list entry without an index slot
                throw;
            }
            while (entries.size() > max_entries)
            {
                index.erase(entries.back().key);
                entries.pop_back();
            }
            return true;
        }
        catch (...)
        {
            reportFailure("put");
            return false;
        }
    }

    /// Called with the version of every agent response: a newer version invalidates everything.
    void observeVersion(const String & version) noexcept
    {
        if (!enabled_)
            return;
        MemoryTrackerBlockerInThread blocker;
        try
        {
            std::lock_guard lock(mutex);
            observeLocked(version);
        }
        catch (...)
        {
            reportFailure("observeVersion");
        }
    }

    /// Drops all entries and forgets the version (agent restarted).
    void reset()
    {
        MemoryTrackerBlockerInThread blocker;
        std::lock_guard lock(mutex);
        entries.clear();
        index.clear();
        current_version.clear();
    }

    size_t size() const
    {
        std::lock_guard lock(mutex);
        return entries.size();
    }

    /// Number of put()/observeVersion() calls that failed (memory) and were skipped.
    UInt64 failures() const { return failure_count.load(std::memory_order_relaxed); }

private:
    struct Entry
    {
        String key;
        bool allowed;
        std::chrono::steady_clock::time_point expires_at;
    };

    static std::optional<std::vector<Int64>> parseVersion(const String & version)
    {
        std::vector<Int64> parts;
        size_t pos = 0;
        while (true)
        {
            size_t dot = version.find('.', pos);
            size_t end = dot == String::npos ? version.size() : dot;
            Int64 value = 0;
            auto [ptr, ec] = std::from_chars(version.data() + pos, version.data() + end, value);
            if (ec != std::errc() || ptr != version.data() + end || end == pos)
                return std::nullopt;
            parts.push_back(value);
            if (dot == String::npos)
                break;
            pos = dot + 1;
        }
        return parts;
    }

    /// true if `version` equals the current one or is newer (then everything was cleared first); false if unusable or older.
    bool observeLocked(const String & version)
    {
        auto parsed = parseVersion(version);
        if (!parsed)
            return false;

        if (current_version.empty())
        {
            current_version = version;   /// may throw: the version then stays unset and nothing else changed
            current_parts = std::move(*parsed);
            return true;
        }
        if (parsed->size() != current_parts.size())
            return false;   // different format: do not guess
        if (*parsed == current_parts)
            return true;
        if (*parsed < current_parts)
            return false;   // out-of-order response from before the last change

        String new_version = version;   /// allocate first: if it throws, no state has changed
        entries.clear();
        index.clear();
        current_version = std::move(new_version);
        current_parts = std::move(*parsed);
        return true;
    }

    /// Called from a catch block. Counts the failure and logs it at most once per minute; never throws.
    void reportFailure(const char * where) noexcept
    {
        const UInt64 count = failure_count.fetch_add(1, std::memory_order_relaxed) + 1;
        try
        {
            const Int64 now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(clock().time_since_epoch()).count();
            Int64 last = last_failure_log_ms.load(std::memory_order_relaxed);
            if (last != no_log_yet && now_ms - last < failure_log_interval_ms)
                return;
            if (!last_failure_log_ms.compare_exchange_strong(last, now_ms, std::memory_order_relaxed))
                return;
            tryLogCurrentException(
                getLogger("RangerDecisionCache"),
                fmt::format("Ranger decision cache {} failed and was skipped ({} failures so far)", where, count));
        }
        catch (...) // NOLINT(bugprone-empty-catch): logging must never make things worse
        {
        }
    }

    const bool enabled_;
    const std::chrono::milliseconds ttl;
    const size_t max_entries;
    Clock clock;

    static constexpr Int64 failure_log_interval_ms = 60'000;
    static constexpr Int64 no_log_yet = std::numeric_limits<Int64>::min();

    std::atomic<UInt64> failure_count{0};
    std::atomic<Int64> last_failure_log_ms{no_log_yet};

    mutable std::mutex mutex;
    std::list<Entry> entries;   /// most recently used first
    std::unordered_map<String, std::list<Entry>::iterator> index;
    String current_version;
    std::vector<Int64> current_parts;
};

}
