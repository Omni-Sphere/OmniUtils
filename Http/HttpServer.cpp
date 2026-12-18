#include "Http/HttpServer.hpp"
#include "Http/CorsMiddleware.hpp"
#include "Http/SubscriptionBroker.hpp"
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/asio/post.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/filesystem.hpp>
#include <boost/json.hpp>
#include <iostream>
#include <fstream>
#include <thread>
#include <vector>
#include <chrono>
#include <cctype>
#include <atomic>
#include <mutex>

#include "JWT.hpp"
#include "Logger.hpp"

namespace beast = boost::beast;
namespace bhttp = boost::beast::http;
namespace bws = boost::beast::websocket;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

namespace omnisphere::net
{
    struct HttpServer::Impl
    {
        std::shared_ptr<Router> router;
        GqlHandler gqlHandler;
        std::string host;
        unsigned short port;
        std::size_t maxBodySize;
        std::size_t threadPoolSize;

        asio::io_context ioc{1};
        std::unique_ptr<tcp::acceptor> acceptor;
        std::unique_ptr<asio::thread_pool> workerPool;
        std::thread acceptorThread;
        std::atomic<bool> isRunning{false};

        Impl(std::shared_ptr<Router> r, const std::string& h, unsigned short p, std::size_t bodyLimit, std::size_t poolSize)
            : router(std::move(r)), host(h), port(p), maxBodySize(bodyLimit), threadPoolSize(poolSize)
        {
            if (threadPoolSize == 0)
            {
                threadPoolSize = std::max<std::size_t>(2, std::thread::hardware_concurrency());
            }
        }

        Impl(GqlHandler handler, const std::string& h, unsigned short p, std::size_t bodyLimit, std::size_t poolSize)
            : gqlHandler(std::move(handler)), host(h), port(p), maxBodySize(bodyLimit), threadPoolSize(poolSize)
        {
            if (threadPoolSize == 0)
            {
                threadPoolSize = std::max<std::size_t>(2, std::thread::hardware_concurrency());
            }
        }

        static std::string ExtractCookieValue(const std::string& cookieHeader, const std::string& name)
        {
            std::string key = name + "=";
            size_t pos = cookieHeader.find(key);
            if (pos == std::string::npos) return "";
            size_t start = pos + key.size();
            size_t end = cookieHeader.find(';', start);
            std::string val = (end == std::string::npos) ? cookieHeader.substr(start) : cookieHeader.substr(start, end - start);
            while (!val.empty() && std::isspace(static_cast<unsigned char>(val.front()))) val.erase(val.begin());
            while (!val.empty() && std::isspace(static_cast<unsigned char>(val.back()))) val.pop_back();
            return val;
        }

        static std::string ExtractTokenFromRequest(const bhttp::request<bhttp::string_body>& req)
        {
            auto authIt = req.find(bhttp::field::authorization);
            if (authIt != req.end())
            {
                std::string authVal(authIt->value());
                if (authVal.rfind("Bearer ", 0) == 0 || authVal.rfind("bearer ", 0) == 0)
                    return authVal.substr(7);
                return authVal;
            }
            auto cookieIt = req.find(bhttp::field::cookie);
            if (cookieIt != req.end())
            {
                std::string cookieStr(cookieIt->value());
                for (const char* cname : { "authToken", "omni_token", "access_token", "jwt", "token" })
                {
                    std::string v = ExtractCookieValue(cookieStr, cname);
                    if (!v.empty()) return v;
                }
            }
            return "";
        }

        static void HandleWebSocketSession(
            beast::tcp_stream stream,
            bhttp::request<bhttp::string_body> upgradeReq,
            std::string clientIp)
        {
            static std::atomic<uint64_t> wsCounter{ 1 };
            std::string sessionId = "ws_" + std::to_string(wsCounter.fetch_add(1));
            std::string initialToken = ExtractTokenFromRequest(upgradeReq);

            try
            {
                stream.expires_never();
                auto ws = std::make_shared<bws::stream<beast::tcp_stream>>(std::move(stream));
                ws->set_option(bws::stream_base::timeout::suggested(beast::role_type::server));
                ws->set_option(bws::stream_base::decorator([](bws::response_type& res) {
                    res.set(bhttp::field::sec_websocket_protocol, "graphql-transport-ws");
                }));

                ws->accept(upgradeReq);

                auto writeMx = std::make_shared<std::mutex>();
                auto sendJson = [ws, writeMx](const std::string& payload) {
                    std::lock_guard<std::mutex> lk(*writeMx);
                    beast::error_code wec;
                    ws->text(true);
                    ws->write(asio::buffer(payload), wec);
                };

                std::string userCode;
                bool initialized = false;

                beast::flat_buffer wsBuffer;
                for (;;)
                {
                    wsBuffer.clear();
                    beast::error_code rec;
                    ws->read(wsBuffer, rec);
                    if (rec) break;

                    std::string rawMsg = beast::buffers_to_string(wsBuffer.data());
                    boost::system::error_code jec;
                    auto parsed = boost::json::parse(rawMsg, jec);
                    if (jec || !parsed.is_object()) continue;

                    const auto& obj = parsed.as_object();
                    if (!obj.contains("type") || !obj.at("type").is_string()) continue;
                    std::string msgType(obj.at("type").as_string());

                    if (msgType == "connection_init")
                    {
                        std::string token = initialToken;
                        if (obj.contains("payload") && obj.at("payload").is_object())
                        {
                            const auto& pl = obj.at("payload").as_object();
                            for (const char* k : { "authorization", "Authorization", "token", "accessToken" })
                            {
                                if (pl.contains(k) && pl.at(k).is_string())
                                {
                                    std::string v(pl.at(k).as_string());
                                    if (v.rfind("Bearer ", 0) == 0 || v.rfind("bearer ", 0) == 0)
                                        token = v.substr(7);
                                    else if (!v.empty())
                                        token = v;
                                    break;
                                }
                            }
                        }

                        if (!token.empty())
                        {
                            try
                            {
                                auto claims = omnisphere::utils::JWT::ValidateToken(token);
                                if (claims.contains("sub") && claims.at("sub").is_string())
                                    userCode = std::string(claims.at("sub").as_string());
                                else if (claims.contains("UserCode") && claims.at("UserCode").is_string())
                                    userCode = std::string(claims.at("UserCode").as_string());
                            }
                            catch (...)
                            {
                                userCode.clear();
                            }
                        }

                        initialized = true;
                        if (!userCode.empty())
                        {
                            bool becameOnline = SubscriptionBroker::Instance().RegisterSessionUser(sessionId, userCode);
                            if (becameOnline)
                            {
                                boost::json::object ev;
                                ev["EventType"] = "USER_ONLINE";
                                ev["UserCode"] = userCode;
                                ev["IsOnline"] = true;
                                boost::json::object dataPayload;
                                dataPayload["OnInternalChatEvent"] = std::move(ev);
                                SubscriptionBroker::Instance().Publish("internal_chat:presence", dataPayload);
                            }
                        }
                        sendJson(R"({"type":"connection_ack"})");
                    }
                    else if (msgType == "ping")
                    {
                        sendJson(R"({"type":"pong"})");
                    }
                    else if (msgType == "subscribe" && initialized)
                    {
                        std::string subId = (obj.contains("id") && obj.at("id").is_string())
                            ? std::string(obj.at("id").as_string()) : "";
                        if (subId.empty() || !obj.contains("payload") || !obj.at("payload").is_object()) continue;

                        const auto& pl = obj.at("payload").as_object();
                        std::string queryStr = (pl.contains("query") && pl.at("query").is_string())
                            ? std::string(pl.at("query").as_string()) : "";

                        if (queryStr.find("OnNotification") != std::string::npos)
                        {
                            if (!userCode.empty())
                            {
                                SubscriptionBroker::Instance().Subscribe(
                                    sessionId, subId, userCode, "notifications:" + userCode, sendJson);
                            }
                            else
                            {
                                boost::json::object errMsg;
                                errMsg["id"] = subId;
                                errMsg["type"] = "error";
                                errMsg["payload"] = boost::json::array{ boost::json::object{{"message", "401 Unauthorized"}} };
                                sendJson(boost::json::serialize(errMsg));
                            }
                        }
                        else if (queryStr.find("OnInternalChatEvent") != std::string::npos)
                        {
                            if (!userCode.empty())
                            {
                                SubscriptionBroker::Instance().Subscribe(
                                    sessionId, subId, userCode, "internal_chat:" + userCode, sendJson);
                                SubscriptionBroker::Instance().Subscribe(
                                    sessionId, subId, userCode, "internal_chat:presence", sendJson);
                            }
                            else
                            {
                                boost::json::object errMsg;
                                errMsg["id"] = subId;
                                errMsg["type"] = "error";
                                errMsg["payload"] = boost::json::array{ boost::json::object{{"message", "401 Unauthorized"}} };
                                sendJson(boost::json::serialize(errMsg));
                            }
                        }
                    }
                    else if (msgType == "complete")
                    {
                        if (obj.contains("id") && obj.at("id").is_string())
                        {
                            SubscriptionBroker::Instance().Unsubscribe(sessionId, std::string(obj.at("id").as_string()));
                        }
                    }
                }
            }
            catch (const std::exception& ex)
            {
                omnisphere::utils::Logger::LogWarning("HttpServer WS", "WebSocket closed [" + clientIp + "]: " + ex.what());
            }

            std::string offlineUser = SubscriptionBroker::Instance().UnsubscribeSession(sessionId);
            if (!offlineUser.empty())
            {
                boost::json::object ev;
                ev["EventType"] = "USER_OFFLINE";
                ev["UserCode"] = offlineUser;
                ev["IsOnline"] = false;
                boost::json::object dataPayload;
                dataPayload["OnInternalChatEvent"] = std::move(ev);
                SubscriptionBroker::Instance().Publish("internal_chat:presence", dataPayload);
            }
        }

        void HandleSession(tcp::socket socket)
        {
            try
            {
                beast::error_code ec;
                beast::flat_buffer buffer;
                beast::tcp_stream stream(std::move(socket));

                boost::system::error_code ep_ec;
                auto remoteEp = stream.socket().remote_endpoint(ep_ec);
                std::string clientIp = !ep_ec ? remoteEp.address().to_string() : "unknown";

                for (;;)
                {
                    stream.expires_after(std::chrono::seconds(30));

                    bhttp::request_parser<bhttp::string_body> parser;
                    parser.body_limit(maxBodySize);

                    bhttp::read(stream, buffer, parser, ec);

                    bhttp::response<bhttp::string_body> res;

                    if (ec == bhttp::error::body_limit || ec == bhttp::error::buffer_overflow)
                    {
                        res.result(bhttp::status::payload_too_large);
                        res.set(bhttp::field::content_type, "application/json");
                        res.body() = R"({"errors":[{"message":"Payload too large. Request body exceeds maximum allowed size."}]})";
                        res.prepare_payload();
                        bhttp::write(stream, res, ec);
                        break;
                    }
                    
                    if (ec)
                    {
                        if (ec != bhttp::error::end_of_stream && ec != beast::error::timeout)
                        {
                            omnisphere::utils::Logger::LogWarning("HttpServer", "HTTP read error from [" + clientIp + "]: " + ec.message());
                        }
                        break;
                    }

                    auto const& req = parser.get();

                    // Upgrade a WebSocket (graphql-transport-ws) en hilo dedicado
                    if (bws::is_upgrade(req))
                    {
                        auto upgradeReq = parser.release();
                        std::thread(
                            &Impl::HandleWebSocketSession,
                            std::move(stream),
                            std::move(upgradeReq),
                            clientIp
                        ).detach();
                        return;
                    }

                    res.version(req.version());
                    res.keep_alive(req.keep_alive());

                    CorsMiddleware::ApplySecurityHeaders(res);

                    std::string method = std::string(req.method_string());
                    std::string target = std::string(req.target());

                    if (req.method() == bhttp::verb::options)
                    {
                        res.result(bhttp::status::no_content);
                        res.prepare_payload();
                    }
                    else if (router)
                    {
                        try
                        {
                            Request netReq;
                            netReq.SetMethod(method);
                            netReq.SetTarget(target);
                            netReq.SetBody(req.body());
                            netReq.SetClientIP(clientIp);

                            for (auto const& field : req)
                            {
                                netReq.SetHeader(std::string(field.name_string()), std::string(field.value()));
                            }

                            Response netRes = router->Dispatch(netReq);

                            res.result(static_cast<bhttp::status>(netRes.StatusCode()));
                            res.set(bhttp::field::content_type, netRes.ContentType());
                            for (const auto& [hdrK, hdrV] : netRes.Headers())
                            {
                                res.set(hdrK, hdrV);
                            }
                            res.body() = netRes.Body();
                            res.prepare_payload();
                        }
                        catch (const std::exception& ex)
                        {
                            omnisphere::utils::Logger::LogError("HttpServer", "Exception in Router::Dispatch (" + method + " " + target + "): " + ex.what());
                            res.result(bhttp::status::internal_server_error);
                            res.set(bhttp::field::content_type, "application/json");
                            res.body() = std::string(R"({"errors":[{"message":"Internal server error: ")") + ex.what() + R"("}]})";
                            res.prepare_payload();
                        }
                    }
                    else if (target == "/graphql" && req.method() == bhttp::verb::post)
                    {
                        try
                        {
                            auto parsed = boost::json::parse(req.body());
                            std::string query;
                            boost::json::value variables = nullptr;

                            if (parsed.is_object())
                            {
                                auto const& obj = parsed.as_object();
                                if (obj.contains("query") && obj.at("query").is_string())
                                {
                                    query = std::string(obj.at("query").as_string());
                                }
                                if (obj.contains("variables"))
                                {
                                    variables = obj.at("variables");
                                }
                            }

                            boost::json::value resultVal;
                            if (gqlHandler)
                            {
                                resultVal = gqlHandler(query, variables);
                            }

                            res.result(bhttp::status::ok);
                            res.set(bhttp::field::content_type, "application/json");
                            res.body() = boost::json::serialize(resultVal);
                            res.prepare_payload();
                        }
                        catch (const std::exception& e)
                        {
                            omnisphere::utils::Logger::LogError("HttpServer", "Exception in GraphQL handler: " + std::string(e.what()));
                            res.result(bhttp::status::internal_server_error);
                            res.set(bhttp::field::content_type, "application/json");
                            res.body() = R"({"errors":[{"message":"Internal server error"}]})";
                            res.prepare_payload();
                        }
                    }
                    else
                    {
                        res.result(bhttp::status::not_found);
                        res.set(bhttp::field::content_type, "application/json");
                        res.body() = R"({"error":"404 Not Found"})";
                        res.prepare_payload();
                    }

                    stream.expires_after(std::chrono::seconds(30));
                    bhttp::write(stream, res, ec);
                    if (ec)
                    {
                        if (ec != bhttp::error::end_of_stream && ec != beast::error::timeout)
                        {
                            omnisphere::utils::Logger::LogWarning("HttpServer", "HTTP write error to [" + clientIp + "]: " + ec.message());
                        }
                        break;
                    }

                    if (!req.keep_alive()) break;
                }

                stream.socket().shutdown(tcp::socket::shutdown_send, ec);
            }
            catch (const std::exception& ex)
            {
                omnisphere::utils::Logger::LogError("HttpServer", std::string("Fatal exception in session worker: ") + ex.what());
            }
            catch (...)
            {
                omnisphere::utils::Logger::LogError("HttpServer", "Unknown fatal exception in session worker.");
            }
        }

        void AcceptLoop()
        {
            while (isRunning)
            {
                beast::error_code ec;
                tcp::socket socket{ioc};
                acceptor->accept(socket, ec);
                if (!ec && isRunning)
                {
                    asio::post(*workerPool, [this, sock = std::move(socket)]() mutable {
                        HandleSession(std::move(sock));
                    });
                }
                else if (ec && isRunning)
                {
                    if (ec != asio::error::operation_aborted)
                    {
                        omnisphere::utils::Logger::LogWarning("HttpServer", "Accept error on port " + std::to_string(port) + ": " + ec.message());
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                }
            }
        }
    };

    HttpServer::HttpServer(std::shared_ptr<Router> router, const std::string& host, unsigned short port, std::size_t maxBodySize, std::size_t threadPoolSize)
        : pImpl(std::make_unique<Impl>(std::move(router), host, port, maxBodySize, threadPoolSize)) {}

    HttpServer::HttpServer(GqlHandler gqlHandler, const std::string& host, unsigned short port, std::size_t maxBodySize, std::size_t threadPoolSize)
        : pImpl(std::make_unique<Impl>(std::move(gqlHandler), host, port, maxBodySize, threadPoolSize)) {}

    HttpServer::~HttpServer()
    {
        Stop();
    }

    void HttpServer::Start()
    {
        auto address = asio::ip::make_address(pImpl->host);
        tcp::endpoint endpoint{address, pImpl->port};

        pImpl->acceptor = std::make_unique<tcp::acceptor>(pImpl->ioc);

        beast::error_code ec;
        pImpl->acceptor->open(endpoint.protocol(), ec);
        if (ec)
        {
            std::string errStr = "Failed to open socket on " + pImpl->host + ":" + std::to_string(pImpl->port) + " (" + ec.message() + ")";
            omnisphere::utils::Logger::LogError("HttpServer", errStr);
            throw std::runtime_error(errStr);
        }

        pImpl->acceptor->set_option(asio::socket_base::reuse_address(true), ec);

        pImpl->acceptor->bind(endpoint, ec);
        if (ec)
        {
            std::string errStr = "Cannot bind to " + pImpl->host + ":" + std::to_string(pImpl->port) + " - Port is already in use by another process or permission denied. (" + ec.message() + ")";
            omnisphere::utils::Logger::LogError("HttpServer", errStr);
            throw std::runtime_error(errStr);
        }

        pImpl->acceptor->listen(asio::socket_base::max_listen_connections, ec);
        if (ec)
        {
            std::string errStr = "Failed to listen on " + pImpl->host + ":" + std::to_string(pImpl->port) + " (" + ec.message() + ")";
            omnisphere::utils::Logger::LogError("HttpServer", errStr);
            throw std::runtime_error(errStr);
        }

        pImpl->workerPool = std::make_unique<asio::thread_pool>(pImpl->threadPoolSize);
        pImpl->isRunning = true;

        std::cout << "\033[32m[OmniNet::HttpServer] Router HTTP Server listening on http://" << pImpl->host << ":" << pImpl->port
                  << " (Thread Pool: " << pImpl->threadPoolSize << " threads)\033[0m" << std::endl;

        pImpl->acceptorThread = std::thread([this]() {
            pImpl->AcceptLoop();
        });
    }

    void HttpServer::Stop()
    {
        if (pImpl->isRunning.exchange(false))
        {
            if (pImpl->acceptor)
            {
                beast::error_code ec;
                pImpl->acceptor->close(ec);
            }
            if (pImpl->workerPool)
            {
                pImpl->workerPool->join();
            }
            if (pImpl->acceptorThread.joinable())
            {
                pImpl->acceptorThread.join();
            }
        }
    }

} // namespace omnisphere::net
