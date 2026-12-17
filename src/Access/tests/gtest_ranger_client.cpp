#include <gtest/gtest.h>

#include <Access/RangerClient.h>
#include <Access/RangerDecisionCache.h>
#include <Poco/Exception.h>
#include <Poco/Net/ServerSocket.h>
#include <Poco/Net/SocketAddress.h>
#include <Poco/Net/StreamSocket.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

using namespace DB;

namespace
{

/// Minimal line-based fake of the Ranger agent: one response line per request line, many requests per connection.
class FakeAgent
{
public:
    using Handler = std::function<String(const String & request)>;

    explicit FakeAgent(Handler handler_)
        : handler(std::move(handler_)), server(Poco::Net::SocketAddress("127.0.0.1", 0))
    {
        acceptor = std::thread([this] { acceptLoop(); });
    }

    ~FakeAgent() { stop(); }

    UInt16 port() const { return server.address().port(); }

    void stop()
    {
        if (stopping.exchange(true))
            return;
        if (acceptor.joinable())
            acceptor.join();
        closeAllConnections();
        std::vector<std::thread> to_join;
        {
            std::lock_guard lock(mutex);
            to_join.swap(workers);
        }
        for (auto & t : to_join)
            t.join();
    }

    /// Simulates the agent dropping idle connections (agent.idleTimeoutMs) or restarting.
    void closeAllConnections()
    {
        std::lock_guard lock(mutex);
        for (auto & connection : connections)
        {
            try
            {
                connection->shutdown();
            }
            catch (...) {} // NOLINT(bugprone-empty-catch)
        }
        connections.clear();
    }

    std::atomic<size_t> accepted{0};
    std::atomic<size_t> requests{0};

private:
    void acceptLoop()
    {
        while (!stopping)
        {
            if (!server.poll(Poco::Timespan(50000), Poco::Net::Socket::SELECT_READ))
                continue;
            auto connection = std::make_shared<Poco::Net::StreamSocket>(server.acceptConnection());
            connection->setReceiveTimeout(Poco::Timespan(50000));
            ++accepted;
            std::lock_guard lock(mutex);
            connections.push_back(connection);
            workers.emplace_back([this, connection] { serve(connection); });
        }
    }

    void serve(std::shared_ptr<Poco::Net::StreamSocket> connection)
    {
        String pending;
        char buffer[4096];
        while (!stopping)
        {
            size_t newline;
            while ((newline = pending.find('\n')) == String::npos)
            {
                int n = 0;
                try
                {
                    n = connection->receiveBytes(buffer, sizeof(buffer));
                }
                catch (const Poco::TimeoutException &)
                {
                    if (stopping)
                        return;
                    continue;
                }
                catch (...)
                {
                    return;
                }
                if (n <= 0)
                    return;
                pending.append(buffer, n);
            }
            String request = pending.substr(0, newline);
            pending.erase(0, newline + 1);
            ++requests;
            String response = handler(request) + "\n";
            try
            {
                connection->sendBytes(response.data(), static_cast<int>(response.size()));
            }
            catch (...)
            {
                return;
            }
        }
    }

    Handler handler;
    Poco::Net::ServerSocket server;
    std::atomic<bool> stopping{false};
    std::thread acceptor;
    std::mutex mutex;
    std::vector<std::shared_ptr<Poco::Net::StreamSocket>> connections;
    std::vector<std::thread> workers;
};

RangerClient::Config makeConfig(const FakeAgent & agent, UInt32 timeout_ms = 2000, UInt32 max_connections = 32)
{
    RangerClient::Config config;
    config.host = "127.0.0.1";
    config.port = agent.port();
    config.connect_timeout_ms = timeout_ms;
    config.send_timeout_ms = timeout_ms;
    config.receive_timeout_ms = timeout_ms;
    config.max_connections = max_connections;
    return config;
}

bool check(RangerClient & client, const String & column = "c")
{
    return client.checkAccess("u", "SELECT", "db", "t", column);
}

}

TEST(RangerClient, DeniesBeforeReady)
{
    FakeAgent agent([](const String &) { return String("ALLOW"); });
    RangerClient client(makeConfig(agent));
    EXPECT_FALSE(check(client));
    EXPECT_EQ(agent.accepted, 0u);
}

TEST(RangerClient, ReusesTheConnection)
{
    FakeAgent agent([](const String &) { return String("ALLOW"); });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    for (int i = 0; i < 20; ++i)
        EXPECT_TRUE(check(client));
    EXPECT_TRUE(client.ping() == false);   // the fake answers ALLOW, not PONG: ping must not treat it as alive
    EXPECT_EQ(agent.requests, 21u);
    EXPECT_EQ(agent.accepted, 1u);
}

TEST(RangerClient, PingStillWorks)
{
    FakeAgent agent([](const String & request) { return request == "PING" ? String("PONG") : String("ALLOW"); });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());
    EXPECT_TRUE(client.ping());
    EXPECT_TRUE(check(client));
    EXPECT_EQ(agent.accepted, 1u);
}

TEST(RangerClient, ConcurrentCallersAreNotSerialized)
{
    std::atomic<int> in_flight{0};
    std::atomic<int> max_in_flight{0};
    FakeAgent agent(
        [&](const String &)
        {
            int now = ++in_flight;
            int seen = max_in_flight.load();
            while (now > seen && !max_in_flight.compare_exchange_weak(seen, now)) {}
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            --in_flight;
            return String("ALLOW");
        });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    constexpr int threads = 8;
    constexpr int per_thread = 10;
    std::atomic<int> allowed{0};
    std::vector<std::thread> pool;
    for (int i = 0; i < threads; ++i)
        pool.emplace_back([&] { for (int j = 0; j < per_thread; ++j) if (check(client)) ++allowed; });
    for (auto & t : pool)
        t.join();

    EXPECT_EQ(allowed, threads * per_thread);
    EXPECT_GT(max_in_flight, 1);                 // requests overlapped: no lock across the IPC call
    EXPECT_LE(agent.accepted, size_t(threads));  // connections are reused, not one per request
}

TEST(RangerClient, MaxConnectionsIsRespected)
{
    FakeAgent agent([](const String &) { std::this_thread::sleep_for(std::chrono::milliseconds(5)); return String("ALLOW"); });
    RangerClient client(makeConfig(agent, 2000, /* max_connections = */ 2));
    client.setReady(agent.port());

    std::atomic<int> allowed{0};
    std::vector<std::thread> pool;
    for (int i = 0; i < 6; ++i)
        pool.emplace_back([&] { for (int j = 0; j < 5; ++j) if (check(client)) ++allowed; });
    for (auto & t : pool)
        t.join();

    EXPECT_EQ(allowed, 30);
    EXPECT_LE(agent.accepted, 2u);
}

TEST(RangerClient, RetriesOnceWhenAPooledConnectionWentStale)
{
    FakeAgent agent([](const String &) { return String("ALLOW"); });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    EXPECT_TRUE(check(client));
    agent.closeAllConnections();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_TRUE(check(client));      // transparent reconnect
    EXPECT_EQ(agent.accepted, 2u);
    EXPECT_TRUE(check(client));      // and the new connection is reused
    EXPECT_EQ(agent.accepted, 2u);
}

TEST(RangerClient, TimeoutIsADenyAndTheConnectionIsNeverReused)
{
    FakeAgent agent(
        [](const String & request)
        {
            if (request.find("slowcol") != String::npos)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(400));
                return String("ALLOW");   // a late ALLOW must never be read as the answer of the next request
            }
            return String("DENY\tnope");
        });
    RangerClient client(makeConfig(agent, /* timeout_ms = */ 100));
    client.setReady(agent.port());

    String reason;
    EXPECT_FALSE(client.checkAccess("u", "SELECT", "db", "t", "slowcol", &reason));
    EXPECT_EQ(reason, "Ranger agent unavailable");
    EXPECT_EQ(agent.requests, 1u);                 // timeouts are not retried

    EXPECT_FALSE(check(client, "othercol"));       // would be true if the stale connection were reused
    EXPECT_EQ(agent.accepted, 2u);
}

TEST(RangerClient, AgentGoneIsADenyNotAnException)
{
    UInt16 port;
    {
        FakeAgent agent([](const String &) { return String("ALLOW"); });
        port = agent.port();
    }
    RangerClient::Config config;
    config.port = port;
    config.connect_timeout_ms = 200;
    RangerClient client(config);
    client.setReady(port);
    EXPECT_FALSE(check(client));
    EXPECT_FALSE(client.ping());
}

TEST(RangerClient, MalformedResponseIsADeny)
{
    FakeAgent agent([](const String &) { return String("MAYBE"); });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());
    EXPECT_FALSE(check(client));
}

namespace
{
/// "ok*" columns are allowed. Answers CHECKB with one A/D per column, CHECK with ALLOW/DENY.
String columnPolicy(const String & request)
{
    if (request.starts_with("CHECKB\t"))
    {
        std::vector<String> fields;
        size_t pos = 0;
        while (true)
        {
            size_t tab = request.find('\t', pos);
            fields.push_back(request.substr(pos, tab == String::npos ? String::npos : tab - pos));
            if (tab == String::npos)
                break;
            pos = tab + 1;
        }
        String out = "BATCH\t";
        for (size_t i = 9; i < fields.size(); ++i)
            out += fields[i].starts_with("ok") ? 'A' : 'D';
        return out;
    }
    if (request.starts_with("CHECK\t"))
        return request.find("\tok") != String::npos ? "ALLOW" : "DENY\tno";
    return "DENY\tunknown command";
}
}

TEST(RangerClient, BatchIsOneRoundTripAndKeepsOrder)
{
    FakeAgent agent(columnPolicy);
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1", "bad", "ok2"}, allowed);
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 0, 1}));
    EXPECT_EQ(agent.requests, 1u);
}

TEST(RangerClient, BatchInvalidOrEmptyColumnsAreDenied)
{
    FakeAgent agent(columnPolicy);
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1", "", "ok\tinjected", "ok2"}, allowed);
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 0, 0, 1}));
}

TEST(RangerClient, BatchBeforeReadyDeniesEverything)
{
    FakeAgent agent(columnPolicy);
    RangerClient client(makeConfig(agent));
    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1", "ok2"}, allowed);
    EXPECT_EQ(allowed, (std::vector<UInt8>{0, 0}));
    EXPECT_EQ(agent.requests, 0u);
}

TEST(RangerClient, BatchMalformedAnswerDeniesEverything)
{
    for (const String & answer : {String("ALLOW"), String("BATCH\tA"), String("BATCH\tAAAA"), String("BATCH\tAxA"), String("")})
    {
        FakeAgent agent([&](const String &) { return answer; });
        RangerClient client(makeConfig(agent));
        client.setReady(agent.port());
        std::vector<UInt8> allowed;
        client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1", "ok2", "ok3"}, allowed);
        EXPECT_EQ(allowed, (std::vector<UInt8>{0, 0, 0})) << "answer: " << answer;
    }
}

TEST(RangerClient, BatchStopOnDenyIsForwarded)
{
    std::mutex m;
    std::vector<String> seen;
    FakeAgent agent(
        [&](const String & request)
        {
            {
                std::lock_guard lock(m);
                seen.push_back(request.substr(0, 9));   // "CHECKB\t<flag>\t"
            }
            return columnPolicy(request);
        });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1"}, allowed, /* stop_on_deny = */ true);
    client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1"}, allowed, /* stop_on_deny = */ false);
    std::lock_guard lock(m);
    ASSERT_EQ(seen.size(), 2u);
    EXPECT_EQ(seen[0], "CHECKB\t1\t");
    EXPECT_EQ(seen[1], "CHECKB\t0\t");
}

TEST(RangerClient, BatchFallsBackToSingleChecksForAnOlderAgent)
{
    std::atomic<size_t> batch_requests{0};
    FakeAgent agent(
        [&](const String & request)
        {
            if (request.starts_with("CHECKB\t"))
            {
                ++batch_requests;
                return String("DENY\tunknown command");
            }
            return columnPolicy(request);
        });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"ok1", "bad", "ok2"}, allowed);
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 0, 1}));
    client.checkAccessBatch("u", "SELECT", "db", "t", {"bad", "ok3"}, allowed);
    EXPECT_EQ(allowed, (std::vector<UInt8>{0, 1}));
    EXPECT_EQ(batch_requests, 1u);   // the agent is asked for a batch only once
}

TEST(RangerClient, BatchIsSplitIntoBoundedRequests)
{
    std::atomic<size_t> max_line{0};
    FakeAgent agent(
        [&](const String & request)
        {
            size_t seen = max_line.load();
            while (request.size() > seen && !max_line.compare_exchange_weak(seen, request.size())) {}
            return columnPolicy(request);
        });
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());

    std::vector<String> columns;
    for (size_t i = 0; i < 5000; ++i)
        columns.push_back((i % 3 == 0 ? "bad_column_name_" : "ok_column_name_") + std::to_string(i));

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", columns, allowed);
    ASSERT_EQ(allowed.size(), columns.size());
    for (size_t i = 0; i < columns.size(); ++i)
        EXPECT_EQ(allowed[i], i % 3 == 0 ? 0 : 1) << i;
    EXPECT_GT(agent.requests, 1u);
    EXPECT_LT(max_line, 64u * 1024u);   // the agent drops lines of 64 KiB and more
}

/// ---- decision cache ----

namespace
{
using TimePoint = std::chrono::steady_clock::time_point;

struct ManualClock
{
    std::shared_ptr<TimePoint> now = std::make_shared<TimePoint>(std::chrono::steady_clock::now());
    RangerDecisionCache::Clock clock() const { auto n = now; return [n] { return *n; }; }
    void advance(std::chrono::milliseconds d) { *now += d; }
};
}

TEST(RangerDecisionCache, DisabledNeverStores)
{
    RangerDecisionCache cache({});
    EXPECT_FALSE(cache.put("k", true, "1.0.0.0"));
    EXPECT_FALSE(cache.get("k").has_value());
}

TEST(RangerDecisionCache, HitMissAndExpiry)
{
    ManualClock clock;
    RangerDecisionCache cache({true, 1000, 10}, clock.clock());
    EXPECT_FALSE(cache.get("k").has_value());
    EXPECT_TRUE(cache.put("k", true, "1.0.0.0"));
    EXPECT_TRUE(cache.put("d", false, "1.0.0.0"));
    ASSERT_TRUE(cache.get("k").has_value());
    EXPECT_TRUE(*cache.get("k"));
    EXPECT_FALSE(*cache.get("d"));
    clock.advance(std::chrono::milliseconds(999));
    EXPECT_TRUE(cache.get("k").has_value());
    clock.advance(std::chrono::milliseconds(2));
    EXPECT_FALSE(cache.get("k").has_value());   // expired
}

TEST(RangerDecisionCache, TtlIsClampedToThePolicyPollingInterval)
{
    ManualClock clock;
    RangerDecisionCache cache({true, 10 * 60 * 1000, 10}, clock.clock());
    cache.put("k", true, "1.0.0.0");
    clock.advance(std::chrono::milliseconds(RangerDecisionCache::max_ttl_ms + 1));
    EXPECT_FALSE(cache.get("k").has_value());
}

TEST(RangerDecisionCache, NewerVersionClearsEverything)
{
    ManualClock clock;
    RangerDecisionCache cache({true, 5000, 10}, clock.clock());
    cache.put("a", true, "5.0.2.1");
    cache.put("b", true, "5.0.2.1");
    cache.observeVersion("5.0.2.1");
    EXPECT_EQ(cache.size(), 2u);
    cache.observeVersion("6.0.2.1");   // a policy refresh
    EXPECT_EQ(cache.size(), 0u);
    EXPECT_FALSE(cache.get("a").has_value());
    cache.put("a", false, "6.0.2.1");
    cache.observeVersion("6.0.3.1");   // a role change
    EXPECT_FALSE(cache.get("a").has_value());
}

TEST(RangerDecisionCache, OlderOrUnusableVersionIsNeverCached)
{
    ManualClock clock;
    RangerDecisionCache cache({true, 5000, 10}, clock.clock());
    EXPECT_TRUE(cache.put("new", true, "7.0.0.0"));
    EXPECT_FALSE(cache.put("old", true, "6.9.9.9"));    // out-of-order response from before the refresh
    cache.observeVersion("6.9.9.9");                    // and it must not rewind the cache
    EXPECT_TRUE(cache.get("new").has_value());
    EXPECT_FALSE(cache.get("old").has_value());
    for (const char * bad : {"", "x", "1..2", "1.2.x", "1.2", "1.2.3.4.5", "-"})
        EXPECT_FALSE(cache.put("bad", true, bad)) << bad;
}

TEST(RangerDecisionCache, ResetForgetsTheVersion)
{
    ManualClock clock;
    RangerDecisionCache cache({true, 5000, 10}, clock.clock());
    cache.put("a", true, "9.0.0.0");
    cache.reset();
    EXPECT_EQ(cache.size(), 0u);
    EXPECT_TRUE(cache.put("a", true, "1.0.0.0"));   // an agent restarted with a lower version is accepted again
}

TEST(RangerDecisionCache, LruEviction)
{
    ManualClock clock;
    RangerDecisionCache cache({true, 5000, 3}, clock.clock());
    cache.put("a", true, "1.0.0.0");
    cache.put("b", true, "1.0.0.0");
    cache.put("c", true, "1.0.0.0");
    cache.get("a");                       // a is now the most recently used
    cache.put("d", true, "1.0.0.0");      // evicts b, the least recently used
    EXPECT_EQ(cache.size(), 3u);
    EXPECT_TRUE(cache.get("a").has_value());
    EXPECT_FALSE(cache.get("b").has_value());
    EXPECT_TRUE(cache.get("c").has_value());
    EXPECT_TRUE(cache.get("d").has_value());
}

TEST(RangerDecisionCache, ConcurrentUse)
{
    RangerDecisionCache cache({true, 5000, 64});
    std::vector<std::thread> pool;
    for (int t = 0; t < 8; ++t)
        pool.emplace_back(
            [&, t]
            {
                for (int i = 0; i < 2000; ++i)
                {
                    String key = "k" + std::to_string((t * 31 + i) % 200);
                    cache.put(key, i % 2 == 0, "1." + std::to_string(i / 500) + ".0.0");
                    cache.get(key);
                }
            });
    for (auto & t : pool)
        t.join();
    EXPECT_LE(cache.size(), 64u);
}

namespace
{
/// Agent that versions its answers: "ALLOW\tv=<ver>" / "DENY\tno\tv=<ver>" for CHECK ... V, "BATCH\t<flags>\t<ver>" for CHECKB.
struct VersionedPolicy
{
    std::atomic<int> version{1};
    std::atomic<bool> send_version{true};
    std::atomic<bool> allow_all{true};

    String operator()(const String & request)
    {
        String suffix = send_version ? "\tv=" + std::to_string(version) + ".0.0.0" : "";
        if (request.starts_with("CHECKB\t"))
        {
            size_t columns = 0;
            size_t pos = 0;
            for (int field = 0; field < 9; ++field)
                pos = request.find('\t', pos) + 1;
            for (size_t i = pos; i <= request.size(); ++i)
                if (i == request.size() || request[i] == '\t')
                    ++columns;
            return "BATCH\t" + String(columns, allow_all ? 'A' : 'D') + (send_version ? "\t" + std::to_string(version) + ".0.0.0" : "");
        }
        return (allow_all ? String("ALLOW") : String("DENY\tno")) + suffix;
    }
};

RangerClient::Config cachedConfig(const FakeAgent & agent, UInt32 ttl_ms = 5000)
{
    auto config = makeConfig(agent);
    config.decision_cache_enabled = true;
    config.decision_cache_ttl_ms = ttl_ms;
    return config;
}
}

TEST(RangerClient, CacheIsOffByDefault)
{
    VersionedPolicy policy;
    FakeAgent agent(std::ref(policy));
    RangerClient client(makeConfig(agent));
    client.setReady(agent.port());
    EXPECT_TRUE(check(client));
    EXPECT_TRUE(check(client));
    EXPECT_EQ(agent.requests, 2u);
}

TEST(RangerClient, CacheServesRepeatedChecks)
{
    VersionedPolicy policy;
    FakeAgent agent(std::ref(policy));
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());
    for (int i = 0; i < 10; ++i)
        EXPECT_TRUE(check(client));
    EXPECT_EQ(agent.requests, 1u);
    EXPECT_TRUE(check(client, "other"));   // another resource is a miss
    EXPECT_EQ(agent.requests, 2u);
    EXPECT_TRUE(client.checkAccess("other_user", "SELECT", "db", "t", "c"));   // key includes the user => miss
    EXPECT_EQ(agent.requests, 3u);
}

TEST(RangerClient, CacheHonoursDeniesToo)
{
    VersionedPolicy policy;
    policy.allow_all = false;
    FakeAgent agent(std::ref(policy));
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());
    String reason;
    EXPECT_FALSE(client.checkAccess("u", "SELECT", "db", "t", "c", &reason));
    EXPECT_FALSE(client.checkAccess("u", "SELECT", "db", "t", "c", &reason));
    EXPECT_EQ(reason, "denied by Ranger (cached)");
    EXPECT_EQ(agent.requests, 1u);
}

TEST(RangerClient, CacheIsInvalidatedByANewPolicyVersion)
{
    VersionedPolicy policy;
    FakeAgent agent(std::ref(policy));
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());
    EXPECT_TRUE(check(client, "a"));
    EXPECT_TRUE(check(client, "b"));
    EXPECT_EQ(agent.requests, 2u);

    policy.version = 2;
    policy.allow_all = false;                  // the policy now denies everything
    EXPECT_TRUE(check(client, "a"));           // still cached: bounded by the TTL...
    EXPECT_FALSE(check(client, "new"));        // ...until any response reports version 2, which drops everything
    EXPECT_FALSE(check(client, "a"));          // "a" is re-asked and now denied
    EXPECT_FALSE(check(client, "b"));
}

TEST(RangerClient, CacheEntriesExpire)
{
    VersionedPolicy policy;
    FakeAgent agent(std::ref(policy));
    RangerClient client(cachedConfig(agent, /* ttl_ms = */ 100));
    client.setReady(agent.port());
    EXPECT_TRUE(check(client));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_TRUE(check(client));
    EXPECT_EQ(agent.requests, 2u);
}

TEST(RangerClient, ResponsesWithoutAVersionAreNeverCached)
{
    VersionedPolicy policy;
    policy.send_version = false;   // e.g. an older agent
    FakeAgent agent(std::ref(policy));
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());
    EXPECT_TRUE(check(client));
    EXPECT_TRUE(check(client));
    EXPECT_EQ(agent.requests, 2u);
}

TEST(RangerClient, ErrorsAndTimeoutsAreNeverCached)
{
    std::atomic<bool> fail{true};
    FakeAgent agent(
        [&](const String &)
        {
            if (fail)
                return String("DENY\tinternal error");   // no version: a transient error
            return String("ALLOW\tv=1.0.0.0");
        });
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());
    EXPECT_FALSE(check(client));
    fail = false;
    EXPECT_TRUE(check(client));   // the error was not cached: asked again
    EXPECT_TRUE(check(client));   // the versioned ALLOW was cached: no request
    EXPECT_EQ(agent.requests, 2u);

    // an agent that is gone: denied, nothing cached
    RangerClient::Config config;
    config.port = 1;
    config.connect_timeout_ms = 100;
    config.decision_cache_enabled = true;
    RangerClient down(config);
    down.setReady(1);
    EXPECT_FALSE(check(down));
}

TEST(RangerClient, BatchUsesAndFillsTheCache)
{
    VersionedPolicy policy;
    FakeAgent agent(std::ref(policy));
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"a", "b", "c"}, allowed);
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 1, 1}));
    EXPECT_EQ(agent.requests, 1u);

    client.checkAccessBatch("u", "SELECT", "db", "t", {"a", "b", "c"}, allowed);   // fully cached
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 1, 1}));
    EXPECT_EQ(agent.requests, 1u);

    EXPECT_TRUE(check(client, "b"));   // and shared with single checks
    EXPECT_EQ(agent.requests, 1u);

    client.checkAccessBatch("u", "SELECT", "db", "t", {"a", "z"}, allowed);        // only "z" is asked
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 1}));
    EXPECT_EQ(agent.requests, 2u);
}

TEST(RangerClient, BatchStopOnDenyDoesNotCacheUnevaluatedColumns)
{
    /// "bad" is denied; the agent reports everything after it as D without evaluating it (stop_on_deny).
    FakeAgent agent(
        [](const String & request)
        {
            if (!request.starts_with("CHECKB\t1\t"))
                return String("ALLOW\tv=1.0.0.0");
            return String("BATCH\tADD\t1.0.0.0");
        });
    RangerClient client(cachedConfig(agent));
    client.setReady(agent.port());

    std::vector<UInt8> allowed;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"a", "bad", "after"}, allowed, /* stop_on_deny = */ true);
    EXPECT_EQ(allowed, (std::vector<UInt8>{1, 0, 0}));

    // "after" was never evaluated, so asking for it again must reach the agent (which allows it) and not be a cached deny
    EXPECT_TRUE(check(client, "after"));
    // "bad" was really denied: a later all-allowed batch is settled by the cached deny without a request
    size_t before = agent.requests;
    client.checkAccessBatch("u", "SELECT", "db", "t", {"a", "bad"}, allowed, /* stop_on_deny = */ true);
    EXPECT_EQ(agent.requests, before);
    EXPECT_EQ(allowed[1], 0);
}
