#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    faults.byzantine_party_ids = {1, 2, 3};
    // P_1, P_2 y P_3 no entregan sus Echo a los demás participantes.
    faults.avss_participant_faults.echo_withholders = {1, 2, 3};

    // Los siete nodos restantes aún deben aportar suficientes aperturas válidas.
    return run_scenario(
        "Three participants withhold every Echo",
        faults,
        {1, 2, 3, 4});
}
