#include <gtest/gtest.h>

#include <Access/RangerClient.h>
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
                seen.push_back(request.substr(0, 8));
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
