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

        void UnsubscribeSession(const std::string& sessionId)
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
    };
} // namespace omnisphere::net

