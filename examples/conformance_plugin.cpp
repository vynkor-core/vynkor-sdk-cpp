// The plugin `wire-conformance` (vynkor-wire, FND-04) checks this SDK
// against. Contract: vynkor-wire docs/CONFORMANCE.md.
//
//     cmake --build build --target conformance_plugin
//     wire-conformance -- build/conformance_plugin

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include "vynkor/concurrent.hpp"
#include "vynkor/confirmation_gate.hpp"

using namespace vynkor;

namespace {

std::vector<uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }

// The harness only sends {"ms":N}; a full JSON parser is not needed here.
long parse_ms(const std::string& params) {
    auto at = params.find("\"ms\"");
    if (at == std::string::npos) return 0;
    at = params.find(':', at);
    return at == std::string::npos ? 0 : std::strtol(params.c_str() + at + 1, nullptr, 10);
}

class Conformance : public ConcurrentHandler {
public:
    Conformance()
        : gate_("conformance", "Conformance confirmation round trip", "{\"type\":\"object\"}",
                ACTION_RISK_HIGH, {"conformance-confirmer"}) {}

    const std::string& id() const override { return id_; }

    PluginManifest manifest() const override {
        PluginManifest m;
        m.add_actions("echo");
        m.add_actions("slow");
        m.add_actions("event_count");
        auto [actions, specs] = gate_.manifest_entries();
        for (const auto& a : actions) m.add_actions(a);
        for (const auto& s : specs) *m.add_action_specs() = s;
        m.add_events("conformance.tick");
        return m;
    }

    void on_init(VynkorClient& client) override { client.subscribe({"conformance.tick"}); }

    std::vector<Envelope> on_action(const ActionRequest& req) override {
        const std::string& a = req.action();
        if (a == "echo") {
            const std::string& p = req.params_json();
            return {response_envelope(req.action_id(), ActionResult::Ok({p.begin(), p.end()}))};
        }
        if (a == "slow") {
            long ms = parse_ms(req.params_json());
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            return {response_envelope(req.action_id(),
                                      ActionResult::Ok(bytes("{\"slept\":" + std::to_string(ms) + "}")))};
        }
        if (a == "event_count") {
            return {response_envelope(
                req.action_id(),
                ActionResult::Ok(bytes("{\"count\":" + std::to_string(events_.load()) + "}")))};
        }
        return gate_.route(req, [](const std::vector<uint8_t>& params) { return ActionResult::Ok(params); });
    }

    std::optional<Envelope> on_event(const Event&) override {
        events_.fetch_add(1);
        return std::nullopt;
    }

private:
    std::string id_ = "conformance-echo";
    std::atomic<uint64_t> events_{0};
    ConfirmationGate gate_;
};

} // namespace

int main() {
    // Lives until the process exits: after a lost connection the loop
    // returns while in-flight handlers still run on detached threads.
    auto* handler = new Conformance();
    try {
        auto client = VynkorClient::connect_from_env();
        const char* token = std::getenv("VYN_JWT_TOKEN");
        serve_concurrent(client, token ? token : "", *handler);
    } catch (const std::exception& e) {
        // non-zero exit: a lost kernel connection must be restartable
        std::fprintf(stderr, "[conformance] %s\n", e.what());
        return 1;
    }
    return 0;
}
