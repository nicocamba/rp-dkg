#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    faults.byzantine_party_ids = {1, 2, 3};
    // P_1, P_2 y P_3 envían Echo válidos a receptores impares, pero alterados
    // a receptores pares. Simula que un emisor da versiones distintas por privado.
    faults.avss_participant_faults.equivocating_echo_senders = {1, 2, 3};

    return run_scenario(
        "Three participants equivocate in their Echo messages",
        faults,
        {1, 2, 3, 4});
}
