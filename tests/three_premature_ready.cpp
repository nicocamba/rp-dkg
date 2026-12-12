#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    faults.byzantine_party_ids = {1, 2, 3};
    // P_1, P_2 y P_3 difunden Ready antes de haber procesado Echo;
    // también repiten el mensaje para comprobar la deduplicación por emisor.
    faults.avss_participant_faults.premature_ready_senders = {1, 2, 3};
    faults.avss_participant_faults.duplicate_ready_senders = {1, 2, 3};

    return run_scenario(
        "Three participants send premature and duplicate Ready messages",
        faults,
        {1, 2, 3, 4});
}
