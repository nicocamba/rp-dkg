#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    faults.byzantine_party_ids = {1, 2, 3};
    // P_1, P_2 y P_3 actúan como Dealers maliciosos y alteran el valor final
    // de su prueba FRI: ninguna consulta pliega a ese valor.
    faults.dealers_with_invalid_proof = {1, 2, 3};

    // El DKG debe rechazarlos y continuar hasta aceptar cuatro AVSS honestos.
    return run_scenario(
        "Three Dealers send an invalid proximity proof",
        faults,
        {4, 5, 6, 7},
        {1, 2, 3});
}
