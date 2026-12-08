#include <Access/RangerClient.h>
#include <Common/Exception.h>
#include <Common/logger_useful.h>
#include <IO/ReadBufferFromPocoSocket.h>
#include <IO/WriteBufferFromPocoSocket.h>
#include <IO/ReadHelpers.h>
#include <IO/WriteHelpers.h>
#include <Poco/Timespan.h>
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
{
}

RangerClient::~RangerClient()
{
    std::lock_guard lock(mutex);
    socket.reset();
}

bool RangerClient::connectImpl()
{
    try
    {
        Poco::Net::SocketAddress address(config.host, config.port);
        auto new_socket = std::make_unique<Poco::Net::StreamSocket>();

        new_socket->connect(address, Poco::Timespan(config.connect_timeout_ms * 1000)); // microseconds
        new_socket->setReceiveTimeout(Poco::Timespan(config.receive_timeout_ms * 1000));
        new_socket->setSendTimeout(Poco::Timespan(config.send_timeout_ms * 1000));
        new_socket->setNoDelay(true); // TCP_NODELAY

        socket = std::move(new_socket);
        LOG_DEBUG(getLogger("RangerClient"), "Connected to Ranger agent at {}:{}", config.host, config.port);
        return true;
    }
    catch (const Poco::Exception & e)
    {
        LOG_WARNING(getLogger("RangerClient"), "Failed to connect to Ranger agent: {}", e.displayText());
        socket.reset();
        return false;
    }
}

bool RangerClient::reconnectImpl()
{
    socket.reset();
    return connectImpl();
}

bool RangerClient::sendRequestImpl(const String & request, String & response_out)
{
    if (!socket)
    {
        if (!connectImpl())
            return false;
    }

    String partial_response;

    try
    {
        // Send request (plain socket write, not WriteBuffer)
        String request_line = request + "\n";
        int sent = socket->sendBytes(request_line.data(), request_line.size());
        if (sent != static_cast<int>(request_line.size()))
        {
            throw Exception(ErrorCodes::NETWORK_ERROR,
                "Failed to send complete request to Ranger agent");
        }

        // Read response line by line using plain recv (no ReadBuffer!)
        // Stop as soon as we see '\n' - do NOT poll again after that
        char buffer[4096];
        response_out.clear();

        while (true)
        {
            // Check if we already have '\n' in accumulated response
            if (response_out.find('\n') != String::npos)
                break;

            // Read more bytes (this will block with socket timeout)
            int received = socket->receiveBytes(buffer, sizeof(buffer));
            if (received <= 0)
            {
                // Connection closed or error
                partial_response = response_out;  // Save for logging
                throw Exception(ErrorCodes::NETWORK_ERROR,
                    "Agent closed connection before sending complete response");
            }

            response_out.append(buffer, received);
        }

        // Trim everything after (and including) '\n'
        size_t newline_pos = response_out.find('\n');
        if (newline_pos != String::npos)
        {
            response_out.resize(newline_pos);
        }

        // Also trim '\r' if present
        while (!response_out.empty() && response_out.back() == '\r')
            response_out.pop_back();

        // Close connection after each request (no keep-alive)
        socket.reset();

        return true;
    }
    catch (const Poco::Exception & e)
    {
        LOG_WARNING(getLogger("RangerClient"),
            "Communication error with Ranger agent: {} (partial: '{}')",
            e.displayText(), partial_response.empty() ? response_out : partial_response);
        socket.reset();
        return false;
    }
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

    std::lock_guard lock(mutex);

    String response;
    if (!sendRequestImpl(request, response))
    {
        if (reason_out)
            *reason_out = "Ranger agent unavailable";
        logRequest(request, "(no response)", false);
        return false;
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
        bool ok;
        {
            std::lock_guard lock(mutex);
            ok = sendRequestImpl(request, response);
        }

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

        constexpr std::string_view result_prefix = "BATCH\t";
        if (!response.starts_with(result_prefix) || response.size() != result_prefix.size() + count)
        {
            LOG_WARNING(getLogger("RangerClient"), "Malformed batch response from Ranger agent: {}", response);
            return;   // remaining columns stay denied
        }

        bool any_denied = false;
        for (size_t k = 0; k < count; ++k)
        {
            const char r = response[result_prefix.size() + k];
            if (r == 'A')
                allowed_out[to_send[begin + k]] = 1;   // only an explicit 'A' allows
            else
                any_denied = true;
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
    std::lock_guard lock(mutex);

    String response;
    if (!sendRequestImpl("PING", response))
        return false;

    return response == "PONG";
}

}
