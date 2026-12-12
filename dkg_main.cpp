#include <iostream>

#include <NTL/ZZ.h>
#include <NTL/ZZ_p.h>

#include "dkg.hpp"

namespace {

void print_result(const DKGResult& result) {
    if (!result.success) {
        std::cout << "DKG failed: " << result.error << "\n";
        if (!result.accepted_dealers.empty()) {
            std::cout << "Dealers accepted before failure:";
            for (const auto dealer : result.accepted_dealers)
                std::cout << " P_" << dealer;
            std::cout << "\n";
        }
        if (!result.rejected_dealers.empty()) {
            std::cout << "Dealers rejected by AVSS:";
            for (const auto dealer : result.rejected_dealers)
                std::cout << " P_" << dealer;
            std::cout << "\n";
        }
        return;
    }

    // Muestra solo el primo, los Dealers aceptados y las shares agregadas;
    // la suma de secretos se mantiene interna para la comprobación.
    std::cout << "Fixed field prime p = " << result.prime << "\n";
    std::cout << "DKG successful. Accepted AVSS Dealers:";
    for (const auto dealer : result.accepted_dealers)
        std::cout << " P_" << dealer;
    std::cout << "\nGlobal shares (sum of accepted Dealers' AVSS shares):\n";
    for (std::size_t i = 0; i < result.global_shares.size(); ++i)
        std::cout << "  P_" << i + 1 << ": "
                  << NTL::rep(result.global_shares[i]) << "\n";
    std::cout << "Reconstruction from t+1 global shares: "
              << (result.reconstruction_matches_secret ? "Valid" : "Invalid")
              << "\n";
}

} // namespace

int main() {
    // La orquestación vive en run_dkg; main solo presenta su resultado final.
    const DKGResult result = run_dkg();
    print_result(result);
    return result.success ? 0 : 1;
}
