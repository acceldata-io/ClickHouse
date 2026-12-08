#pragma once

#include <base/types.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <functional>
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

    using Clock = std::function<std::chrono::steady_clock::time_point()>;

    explicit RangerDecisionCache(const Config & config_, Clock clock_ = [] { return std::chrono::steady_clock::now(); })
        : enabled_(config_.enabled && config_.max_entries > 0 && config_.ttl_ms > 0)
        , ttl(std::chrono::milliseconds(std::min(config_.ttl_ms, max_ttl_ms)))
        , max_entries(config_.max_entries)
        , clock(std::move(clock_))
    {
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
            entries.erase(it->second);
            index.erase(it);
            return std::nullopt;
        }
        entries.splice(entries.begin(), entries, it->second);   // most recently used first
        return it->second->allowed;
    }

    /// Stores a decision made under `version`. Returns false (nothing stored) if the version is unusable or older than
    /// the newest one seen. A newer version first clears the cache.
    bool put(const String & key, bool allowed, const String & version)
    {
        if (!enabled_)
            return false;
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
        index.emplace(key, entries.begin());
        while (entries.size() > max_entries)
        {
            index.erase(entries.back().key);
            entries.pop_back();
        }
        return true;
    }

    /// Called with the version of every agent response: a newer version invalidates everything.
    void observeVersion(const String & version)
    {
        if (!enabled_)
            return;
        std::lock_guard lock(mutex);
        observeLocked(version);
    }

    /// Drops all entries and forgets the version (agent restarted).
    void reset()
    {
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
            current_version = version;
            current_parts = std::move(*parsed);
            return true;
        }
        if (parsed->size() != current_parts.size())
            return false;   // different format: do not guess
        if (*parsed == current_parts)
            return true;
        if (*parsed < current_parts)
            return false;   // out-of-order response from before the last change

        entries.clear();
        index.clear();
        current_version = version;
        current_parts = std::move(*parsed);
        return true;
    }

    const bool enabled_;
    const std::chrono::milliseconds ttl;
    const size_t max_entries;
    Clock clock;

    mutable std::mutex mutex;
    std::list<Entry> entries;   /// most recently used first
    std::unordered_map<String, std::list<Entry>::iterator> index;
    String current_version;
    std::vector<Int64> current_parts;
};

}
