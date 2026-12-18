#pragma once

#include <boost/json.hpp>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <algorithm>

namespace omnisphere::net
{
    /**
     * Thread-safe in-memory Pub/Sub broker for GraphQL Subscriptions over WebSocket
     * (graphql-transport-ws). Designed to be reused across domains:
     *   - "notifications:<userCode>"
     *   - "whatsapp:<conversationId>"
     *   - etc.
     */
    class SubscriptionBroker
    {
    public:
        using SendFn = std::function<void(const std::string& jsonMessage)>;

        struct SubscriptionEntry
        {
            std::string sessionId;
            std::string subscriptionId;
            std::string userCode;
            std::string topic;
            SendFn send;
        };

        static SubscriptionBroker& Instance()
        {
            static SubscriptionBroker instance;
            return instance;
        }

        void Subscribe(
            const std::string& sessionId,
            const std::string& subscriptionId,
            const std::string& userCode,
            const std::string& topic,
            SendFn sendFn)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto& list = m_topics[topic];
            // Replace if same sessionId + subscriptionId already exists
            list.erase(
                std::remove_if(list.begin(), list.end(), [&](const SubscriptionEntry& e) {
                    return e.sessionId == sessionId && e.subscriptionId == subscriptionId;
                }),
                list.end()
            );
            list.push_back(SubscriptionEntry{
                sessionId,
                subscriptionId,
                userCode,
                topic,
                std::move(sendFn)
            });
        }

        void Unsubscribe(const std::string& sessionId, const std::string& subscriptionId)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto it = m_topics.begin(); it != m_topics.end();)
            {
                auto& list = it->second;
                list.erase(
                    std::remove_if(list.begin(), list.end(), [&](const SubscriptionEntry& e) {
                        return e.sessionId == sessionId && e.subscriptionId == subscriptionId;
                    }),
                    list.end()
                );
                if (list.empty())
                    it = m_topics.erase(it);
                else
                    ++it;
            }
        }

        /**
         * Registers an authenticated userCode for a WebSocket session.
         * Returns true if the user transitioned from offline (0 sessions) to online (1 session).
         */
        bool RegisterSessionUser(const std::string& sessionId, const std::string& userCode)
        {
            if (sessionId.empty() || userCode.empty()) return false;
            bool becameOnline = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                auto prevIt = m_sessionUsers.find(sessionId);
                if (prevIt != m_sessionUsers.end())
                {
                    if (prevIt->second == userCode) return false;
                    auto cntIt = m_userSessionCounts.find(prevIt->second);
                    if (cntIt != m_userSessionCounts.end() && --cntIt->second <= 0)
                    {
                        m_userSessionCounts.erase(cntIt);
                    }
                }
                m_sessionUsers[sessionId] = userCode;
                int newCount = ++m_userSessionCounts[userCode];
                becameOnline = (newCount == 1);
            }
            return becameOnline;
        }

        bool IsUserOnline(const std::string& userCode)
        {
            if (userCode.empty()) return false;
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_userSessionCounts.find(userCode);
            return it != m_userSessionCounts.end() && it->second > 0;
        }

        std::vector<std::string> GetConnectedUsers()
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            std::vector<std::string> out;
            out.reserve(m_userSessionCounts.size());
            for (const auto& kv : m_userSessionCounts)
            {
                if (kv.second > 0 && !kv.first.empty())
                {
                    out.push_back(kv.first);
                }
            }
            return out;
        }

        std::string UnsubscribeSession(const std::string& sessionId)
        {
            std::string becameOfflineUser;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (auto it = m_topics.begin(); it != m_topics.end();)
                {
                    auto& list = it->second;
                    list.erase(
                        std::remove_if(list.begin(), list.end(), [&](const SubscriptionEntry& e) {
                            return e.sessionId == sessionId;
                        }),
                        list.end()
                    );
                    if (list.empty())
                        it = m_topics.erase(it);
                    else
                        ++it;
                }

                auto uIt = m_sessionUsers.find(sessionId);
                if (uIt != m_sessionUsers.end())
                {
                    std::string uCode = uIt->second;
                    m_sessionUsers.erase(uIt);
                    auto cntIt = m_userSessionCounts.find(uCode);
                    if (cntIt != m_userSessionCounts.end() && --cntIt->second <= 0)
                    {
                        m_userSessionCounts.erase(cntIt);
                        becameOfflineUser = std::move(uCode);
                    }
                }
            }
            return becameOfflineUser;
        }

        /**
         * Publishes a GraphQL `next` payload to all subscribers of `topic`.
         * Each subscriber receives:
         *   { "id": "<subscriptionId>", "type": "next", "payload": { "data": dataPayload } }
         */
        void Publish(const std::string& topic, const boost::json::object& dataPayload)
        {
            std::vector<SubscriptionEntry> targets;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                auto it = m_topics.find(topic);
                if (it == m_topics.end() || it->second.empty()) return;
                targets = it->second;
            }

            for (const auto& entry : targets)
            {
                if (!entry.send) continue;
                try
                {
                    boost::json::object msg;
                    msg["id"] = entry.subscriptionId;
                    msg["type"] = "next";
                    boost::json::object payload;
                    payload["data"] = dataPayload;
                    msg["payload"] = std::move(payload);
                    entry.send(boost::json::serialize(msg));
                }
                catch (...)
                {
                    // Ignore dead sessions; they will be cleaned up on socket close
                }
            }
        }

    private:
        SubscriptionBroker() = default;
        std::mutex m_mutex;
        std::unordered_map<std::string, std::vector<SubscriptionEntry>> m_topics;
        std::unordered_map<std::string, std::string> m_sessionUsers;
        std::unordered_map<std::string, int> m_userSessionCounts;
    };
} // namespace omnisphere::net

