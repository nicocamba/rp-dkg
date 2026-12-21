// Benchmark of the original C++ code: Deal + verification of the Deal by one
// participant, repeated, in both modes. Equivalent to examples/benchmark.rs.
#include <chrono>
#include <iostream>
#include "protocolo_avss/auxiliares/system_parameters.hpp"
#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"

int main() {
    init_field(system_prime());
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD, reps = 50;
    for (ProximityMode mode : {ProximityMode::Exact, ProximityMode::Fri}) {
        AvssSessionContext ctx;
        ctx.session_id = {'b', 'e', 'n', 'c', 'h'};
        ctx.proximity = mode;
        double deal_ms = 0, verify_ms = 0;
        for (std::size_t k = 0; k < reps; ++k) {
            auto t0 = std::chrono::steady_clock::now();
            DealResult d = run_deal(random_element(), n, t, ctx);
            auto t1 = std::chrono::steady_clock::now();
            ParticipantState p = init_participant(5, n, t, ctx);
            auto r = receive_deal(p, d.broadcast_data, d.private_data[5]);
            auto t2 = std::chrono::steady_clock::now();
            if (!p.hon_d || r.echoes.size() != n - 1) return 1;
            deal_ms += std::chrono::duration<double, std::milli>(t1 - t0).count();
            verify_ms += std::chrono::duration<double, std::milli>(t2 - t1).count();
        }
        std::cout << proximity_mode_name(mode) << ": deal " << deal_ms / reps << " ms, verify "
                  << verify_ms / reps << " ms\n";
    }
}
