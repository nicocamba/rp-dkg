#ifndef DKG_TEST_SUPPORT_H
#define DKG_TEST_SUPPORT_H

#include <iostream>
#include <string>
#include <vector>

#include "dkg.hpp"

// Un escenario en un modo de prueba de proximidad.
inline int run_scenario_mode(
    const std::string& scenario_name,
    const DKGFaultPlan& faults,
    const std::vector<std::size_t>& expected_accepted,
    const std::vector<std::size_t>& expected_rejected,
    ProximityMode mode
) {
    std::cout << "\n========== TEST (" << proximity_mode_name(mode) << " mode): "
              << scenario_name << " ==========\n";
    const DKGResult result = run_dkg(faults, mode);

    const bool passed = result.success &&
        result.reconstruction_matches_secret &&
        result.accepted_dealers == expected_accepted &&
        result.rejected_dealers == expected_rejected;

    std::cout << "[TEST] Accepted Dealers:";
    for (const auto dealer : result.accepted_dealers)
        std::cout << " P_" << dealer;
    std::cout << "\n[TEST] Rejected Dealers:";
    for (const auto dealer : result.rejected_dealers)
        std::cout << " P_" << dealer;
    std::cout << "\n[TEST] Global-share reconstruction: "
              << (result.reconstruction_matches_secret ? "Valid" : "Invalid")
              << "\n[TEST] " << (passed ? "PASS" : "FAIL") << ": "
              << scenario_name << "\n";

    if (!result.success)
        std::cout << "[TEST] DKG error: " << result.error << "\n";
    return passed ? 0 : 1;
}

// Cada escenario se ejecuta con los dos modos (cambio 10): tiene que pasar en ambos.
inline int run_scenario(
    const std::string& scenario_name,
    const DKGFaultPlan& faults,
    const std::vector<std::size_t>& expected_accepted,
    const std::vector<std::size_t>& expected_rejected = {}
) {
    const int exact = run_scenario_mode(scenario_name, faults, expected_accepted,
                                        expected_rejected, ProximityMode::Exact);
    const int fri = run_scenario_mode(scenario_name, faults, expected_accepted,
                                      expected_rejected, ProximityMode::Fri);
    return (exact == 0 && fri == 0) ? 0 : 1;
}

#endif // DKG_TEST_SUPPORT_H
