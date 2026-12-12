#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    faults.byzantine_party_ids = {1, 2, 3};
    // P_1, P_2 y P_3 alteran a_ij; la ruta Merkle de psi deja de verificar.
    faults.avss_participant_faults.forged_echo_senders = {1, 2, 3};

    // Los receptores deben descartar esos Echo y usar las aperturas honestas.
    return run_scenario(
        "Three participants send forged Echo values",
        faults,
        {1, 2, 3, 4});
}
