#include <iostream>

#include <NTL/ZZ_p.h>

#include "avss.hpp"

namespace {

void print_result(const AVSSResult& result) {
    if (!result.success) {
        std::cout << "AVSS failed: " << result.error << "\n";
        return;
    }

    // La demo enseña los valores públicos de sistema y las shares privadas
    // simuladas de cada party; el secreto del Dealer no se imprime.
    std::cout << "Field prime p = " << result.prime << "\n";
    std::cout << "p bit length = " << NTL::NumBits(result.prime) << "\n";
    std::cout << "AVSS successful. Shares returned for each participant:\n";
    for (std::size_t i = 0; i < result.shares.size(); ++i)
        std::cout << "  P_" << i + 1 << ": " << NTL::rep(result.shares[i]) << "\n";
    std::cout << "Secret reconstruction from t+1 shares: "
              << (result.reconstruction_matches_secret ? "Valid" : "Invalid") << "\n";
}

} // namespace

int main() {
    // Ejecuta una instancia completa AVSS y usa el código de salida para indicar éxito.
    const AVSSResult result = run_avss();
    print_result(result);
    return result.success ? 0 : 1;
}
