#include <Access/RangerClient.h>
#include <Common/Exception.h>
#include <Common/logger_useful.h>
#include <IO/ReadBufferFromPocoSocket.h>
#include <IO/WriteBufferFromPocoSocket.h>
#include <IO/ReadHelpers.h>
#include <IO/WriteHelpers.h>
#include <Poco/Exception.h>
#include <Poco/Net/NetException.h>
#include <Poco/Timespan.h>
#include <chrono>
#include <string>
#include <string_view>

namespace DB
{

namespace ErrorCodes
{
    extern const int BAD_ARGUMENTS;
    extern const int NETWORK_ERROR;
}

RangerClient::RangerClient(const Config & config_)
    : config(config_)
    , decision_cache(RangerDecisionCache::Config{config_.decision_cache_enabled, config_.decision_cache_ttl_ms, config_.decision_cache_max_entries})
{
}

RangerClient::~RangerClient()
{
    std::lock_guard lock(mutex);
    idle_connections.clear();
}

void RangerClient::dropIdleConnectionsLocked()
{
    open_connections -= idle_connections.size();
    idle_connections.clear();
    connection_released.notify_all();
}

std::unique_ptr<Poco::Net::StreamSocket> RangerClient::acquireConnection(bool & reused)
{
    Config cfg;
    {
        std::unique_lock lock(mutex);
        const bool have_slot = connection_released.wait_for(
            lock,
            std::chrono::milliseconds(config.receive_timeout_ms),
            [&] { return !idle_connections.empty() || open_connections < config.max_connections; });
        if (!have_slot)
        {
            LOG_WARNING(getLogger("RangerClient"), "No free connection to the Ranger agent (max_connections={})", config.max_connections);
            return nullptr;
        }

        if (!idle_connections.empty())
        {
            auto connection = std::move(idle_connections.back());
            idle_connections.pop_back();
            reused = true;
            return connection;
        }

        ++open_connections;   // reserve the slot, connect outside the lock
        cfg = config;
    }

    reused = false;
    try
    {
        Poco::Net::SocketAddress address(cfg.host, cfg.port);
        auto connection = std::make_unique<Poco::Net::StreamSocket>();
        connection->connect(address, Poco::Timespan(cfg.connect_timeout_ms * 1000)); // microseconds
        connection->setReceiveTimeout(Poco::Timespan(cfg.receive_timeout_ms * 1000));
        connection->setSendTimeout(Poco::Timespan(cfg.send_timeout_ms * 1000));
        connection->setNoDelay(true); // TCP_NODELAY
        LOG_DEBUG(getLogger("RangerClient"), "Connected to Ranger agent at {}:{}", cfg.host, cfg.port);
        return connection;
    }
    catch (const Poco::Exception & e)
    {
        LOG_WARNING(getLogger("RangerClient"), "Failed to connect to Ranger agent: {}", e.displayText());
        std::lock_guard lock(mutex);
        --open_connections;
        dropIdleConnectionsLocked();   // the agent is not reachable, pooled connections are dead too
        connection_released.notify_one();
        return nullptr;
    }
}

void RangerClient::releaseConnection(std::unique_ptr<Poco::Net::StreamSocket> connection)
{
    std::lock_guard lock(mutex);
    idle_connections.push_back(std::move(connection));
    connection_released.notify_one();
}

void RangerClient::discardConnection(std::unique_ptr<Poco::Net::StreamSocket> connection)
{
    connection.reset();
    std::lock_guard lock(mutex);
    --open_connections;
    connection_released.notify_one();
}

RangerClient::IoResult RangerClient::exchange(Poco::Net::StreamSocket & connection, const String & request, String & response_out)
{
    try
    {
        const String request_line = request + "\n";
        size_t sent_total = 0;
        while (sent_total < request_line.size())
        {
            int sent = connection.sendBytes(request_line.data() + sent_total, static_cast<int>(request_line.size() - sent_total));
            if (sent <= 0)
                return IoResult::Closed;
            sent_total += sent;
        }

        // Read the response line with plain recv (no ReadBuffer), stop as soon as '\n' is seen.
        char buffer[4096];
        response_out.clear();
        size_t newline_pos = String::npos;
        while ((newline_pos = response_out.find('\n')) == String::npos)
        {
            int received = connection.receiveBytes(buffer, sizeof(buffer));
            if (received <= 0)
                return IoResult::Closed;   // closed before a complete response line
            response_out.append(buffer, received);
        }

        // Exactly one line per request. Anything after it means the stream is out of sync: never reuse it.
        if (newline_pos + 1 != response_out.size())
            return IoResult::Error;

        response_out.resize(newline_pos);
        while (!response_out.empty() && response_out.back() == '\r')
            response_out.pop_back();
        return IoResult::Ok;
    }
    catch (const Poco::TimeoutException & e)
    {
        LOG_WARNING(getLogger("RangerClient"), "Timeout talking to Ranger agent: {} (partial: '{}')", e.displayText(), response_out);
        return IoResult::Timeout;
    }
    catch (const Poco::Net::ConnectionResetException &)
    {
        return IoResult::Closed;
    }
    catch (const Poco::Net::ConnectionAbortedException &)
    {
        return IoResult::Closed;
    }
    catch (const Poco::Exception & e)
    {
        LOG_WARNING(getLogger("RangerClient"), "Communication error with Ranger agent: {} (partial: '{}')", e.displayText(), response_out);
        return IoResult::Error;
    }
}

bool RangerClient::sendRequestImpl(const String & request, String & response_out)
{
    for (int attempt = 0; attempt < 2; ++attempt)
    {
        bool reused = false;
        auto connection = acquireConnection(reused);
        if (!connection)
            return false;

        const IoResult result = exchange(*connection, request, response_out);
        if (result == IoResult::Ok)
        {
            releaseConnection(std::move(connection));
            return true;
        }

        discardConnection(std::move(connection));
        response_out.clear();

        // A pooled connection the agent closed while it was idle (send fails with EPIPE/reset, or EOF instead of an
        // answer) is not an error of this request: it was not answered, and CHECK/PING/REFRESH are idempotent, so
        // repeat it once on a fresh connection. A timeout is never retried (it would double the latency and the agent
        // may still be working on it) => deny.
        if (result != IoResult::Timeout && reused && attempt == 0)
        {
            {
                std::lock_guard lock(mutex);
                dropIdleConnectionsLocked();   // the others are most likely stale as well
            }
            continue;
        }

        LOG_WARNING(getLogger("RangerClient"), "Communication error with Ranger agent (no usable response)");
        return false;
    }
    return false;
}

void RangerClient::sanitizeField(const String & field, const String & field_name)
{
    if (field.find('\t') != String::npos || field.find('\n') != String::npos)
    {
        throw Exception(ErrorCodes::BAD_ARGUMENTS,
            "Ranger: {} contains tab or newline (potential injection): '{}'",
            field_name, field);
    }
}

void RangerClient::logRequest(const String & request, const String & response, bool allowed)
{
    // Escape newlines for visibility in logs
    String escaped_response = response;
    std::replace(escaped_response.begin(), escaped_response.end(), '\n', ' ');
    std::replace(escaped_response.begin(), escaped_response.end(), '\r', ' ');

    LOG_DEBUG(getLogger("RangerClient"),
        "Ranger: request=[{}] raw_response=[{}] decision={}",
        request, escaped_response, allowed ? "ALLOW" : "DENY");
}

bool RangerClient::checkAccess(
    const String & user,
    const String & privileges,
    const String & database,
    const String & table,
    const String & column,
    String * reason_out,
    const String & parameter,
    const String & client_ip)
{
    // Before READY, deny everything
    if (!isReady())
    {
        if (reason_out)
            *reason_out = "Ranger agent not ready";
        LOG_DEBUG(getLogger("RangerClient"), "Ranger agent not ready, denying request");
        return false;
    }

    // Sanitize inputs
    try
    {
        sanitizeField(user, "user");
        sanitizeField(privileges, "privileges");
        sanitizeField(database, "database");
        sanitizeField(table, "table");
        sanitizeField(column, "column");
        sanitizeField(parameter, "parameter");
        sanitizeField(client_ip, "client_ip");
    }
    catch (const Exception & e)
    {
        if (reason_out)
            *reason_out = e.message();
        LOG_WARNING(getLogger("RangerClient"), "Sanitization failed: {}", e.message());
        return false;
    }

    // Build request: CHECK\tuser\tprivileges\tdatabase\ttable\tcolumn\tgroups\tparameter\tclient_ip
    // Missing database/table/column are sent as empty strings (never dropped); groups is left empty.
    // client_ip is the optional last field: always present (empty when unknown) so later fields keep their position.
    String request = "CHECK\t" + user + "\t" + privileges + "\t" + database + "\t" + table + "\t" + column + "\t\t" + parameter
        + "\t" + client_ip;

    // Decision cache (off by default). A hit is answered without asking the agent (and without a Ranger audit event).
    String cache_key;
    if (decision_cache.enabled())
    {
        cache_key = RangerDecisionCache::makeKey(user, privileges, database, table, column, parameter);
        if (auto cached = decision_cache.get(cache_key))
        {
            if (!*cached && reason_out)
                *reason_out = "denied by Ranger (cached)";
            return *cached;
        }
        request += "\tV";   // ask the agent for the policy version the decision is made under
    }

    String response;
    if (!sendRequestImpl(request, response))
    {
        if (reason_out)
            *reason_out = "Ranger agent unavailable";
        logRequest(request, "(no response)", false);
        return false;
    }

    // The agent appends "\tv=<policy version>" when asked and when the version is known and stable (reasons never contain a tab).
    String policy_version;
    if (decision_cache.enabled())
    {
        size_t version_pos = response.rfind("\tv=");
        if (version_pos != String::npos)
        {
            policy_version = response.substr(version_pos + 3);
            response.resize(version_pos);
        }
    }

    // Parse response: "ALLOW" or "DENY\treason"
    bool allowed = false;
    String reason;

    if (response.starts_with("ALLOW"))
    {
        allowed = true;
    }
    else if (response.starts_with("DENY"))
    {
        allowed = false;
        // Extract reason after "DENY\t"
        size_t tab_pos = response.find('\t');
        if (tab_pos != String::npos && tab_pos + 1 < response.size())
        {
            reason = response.substr(tab_pos + 1);
        }
        else
        {
            reason = "denied by Ranger";
        }
    }
    else
    {
        // Malformed response => deny
        allowed = false;
        reason = "malformed response from Ranger: " + response;
        LOG_WARNING(getLogger("RangerClient"), "Malformed response from Ranger agent: {}", response);
    }

    if (reason_out)
        *reason_out = reason;

    // Cache only an explicit answer that carries its policy version. Never errors, timeouts or malformed answers.
    if (decision_cache.enabled() && !policy_version.empty())
    {
        decision_cache.observeVersion(policy_version);
        if (response == "ALLOW" || response.starts_with("DENY"))
            decision_cache.put(cache_key, allowed, policy_version);
    }

    logRequest(request, response, allowed);
    return allowed;
}

void RangerClient::checkAccessBatch(
    const String & user,
    const String & privileges,
    const String & database,
    const String & table,
    const std::vector<String> & columns,
    std::vector<UInt8> & allowed_out,
    bool stop_on_deny,
    const String & parameter,
    const String & client_ip)
{
    allowed_out.assign(columns.size(), 0);   // deny unless the agent says otherwise
    if (columns.empty() || !isReady())
        return;

    try
    {
        sanitizeField(user, "user");
        sanitizeField(privileges, "privileges");
        sanitizeField(database, "database");
        sanitizeField(table, "table");
        sanitizeField(parameter, "parameter");
        sanitizeField(client_ip, "client_ip");
    }
    catch (const Exception & e)
    {
        LOG_WARNING(getLogger("RangerClient"), "Sanitization failed: {}", e.message());
        return;
    }

    /// Only valid, non-empty column names are sent; the others stay denied (as the single check would deny them).
    std::vector<size_t> to_send;
    to_send.reserve(columns.size());
    for (size_t i = 0; i < columns.size(); ++i)
    {
        const auto & column = columns[i];
        if (!column.empty() && column.find('\t') == String::npos && column.find('\n') == String::npos)
            to_send.push_back(i);
    }

    /// Decision cache: answer what is cached, ask the agent only about the rest.
    const bool use_cache = decision_cache.enabled();
    auto cache_key = [&](size_t i) { return RangerDecisionCache::makeKey(user, privileges, database, table, columns[i], parameter); };
    if (use_cache)
    {
        std::vector<size_t> misses;
        misses.reserve(to_send.size());
        for (size_t i : to_send)
        {
            if (auto cached = decision_cache.get(cache_key(i)))
            {
                allowed_out[i] = *cached ? 1 : 0;
                if (stop_on_deny && !*cached)
                    return;   // the caller needs "all allowed": a cached deny settles it
            }
            else
                misses.push_back(i);
        }
        to_send.swap(misses);
        if (to_send.empty())
            return;
    }

    auto check_one_by_one = [&](size_t from)
    {
        for (size_t k = from; k < to_send.size(); ++k)
        {
            size_t i = to_send[k];
            allowed_out[i] = checkAccess(user, privileges, database, table, columns[i], nullptr, parameter, client_ip) ? 1 : 0;
            if (stop_on_deny && !allowed_out[i])
                return;
        }
    };

    if (!batch_supported.load(std::memory_order_acquire))
    {
        check_one_by_one(0);
        return;
    }

    /// The agent bounds a request line at 64 KiB; stay well below it.
    static constexpr size_t max_request_bytes = 32 * 1024;
    const String prefix = String("CHECKB\t") + (stop_on_deny ? "1" : "0") + "\t" + user + "\t" + privileges + "\t" + database + "\t" + table
        + "\t\t" + parameter + "\t" + client_ip;   // groups are left empty, like in checkAccess()

    size_t begin = 0;
    while (begin < to_send.size())
    {
        String request = prefix;
        size_t end = begin;
        while (end < to_send.size() && (end == begin || request.size() + 1 + columns[to_send[end]].size() <= max_request_bytes))
        {
            request += '\t';
            request += columns[to_send[end]];
            ++end;
        }
        const size_t count = end - begin;

        String response;
        const bool ok = sendRequestImpl(request, response);

        if (!ok)
        {
            logRequest("CHECKB (" + std::to_string(count) + " columns of " + database + "." + table + ")", "(no response)", false);
            return;   // remaining columns stay denied
        }

        if (response.starts_with("DENY\tunknown command"))
        {
            LOG_WARNING(getLogger("RangerClient"), "Ranger agent does not support batch checks, using single checks");
            batch_supported.store(false, std::memory_order_release);
            check_one_by_one(begin);
            return;
        }

        // "BATCH\t<one A/D per column>[\t<policy version>]"
        constexpr std::string_view result_prefix = "BATCH\t";
        String policy_version;
        String flags;
        if (response.starts_with(result_prefix))
        {
            size_t flags_end = response.find('\t', result_prefix.size());
            flags = response.substr(result_prefix.size(), flags_end == String::npos ? String::npos : flags_end - result_prefix.size());
            if (flags_end != String::npos)
                policy_version = response.substr(flags_end + 1);
        }
        // Fail closed on any garbled answer: a wrong length or a flag other than A/D means the whole answer is not trusted.
        if (!response.starts_with(result_prefix) || flags.size() != count || flags.find_first_not_of("AD") != String::npos)
        {
            LOG_WARNING(getLogger("RangerClient"), "Malformed batch response from Ranger agent: {}", response);
            return;   // remaining columns stay denied
        }

        const bool cache_it = use_cache && !policy_version.empty();
        if (cache_it)
            decision_cache.observeVersion(policy_version);

        bool any_denied = false;
        for (size_t k = 0; k < count; ++k)
        {
            const char r = flags[k];
            if (r == 'A')
                allowed_out[to_send[begin + k]] = 1;   // only an explicit 'A' allows
            else
                any_denied = true;

            // With stop_on_deny the agent reports every column after the first denied one as D without evaluating it:
            // such a D is not a decision and must not be cached. Only explicit A/D answers are cached.
            const bool evaluated = !stop_on_deny || !any_denied || (r == 'D' && flags.find('D') == k);
            if (cache_it && evaluated && (r == 'A' || r == 'D'))
                decision_cache.put(cache_key(to_send[begin + k]), r == 'A', policy_version);
        }
        LOG_DEBUG(getLogger("RangerClient"), "Ranger batch: user={} privilege=[{}] {}.{} columns={} response=[{}]",
            user, privileges, database, table, count, response);

        if (stop_on_deny && any_denied)
            return;
        begin = end;
    }
}

bool RangerClient::ping()
{
    String response;
    if (!sendRequestImpl("PING", response))
        return false;

    return response == "PONG";
}

}
