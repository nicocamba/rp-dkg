#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    faults.byzantine_party_ids = {1, 2, 3};
    // Los Dealers P_1, P_2 y P_3 mandan a P_5, P_6 y P_7 (honestas) una fila
    // privada que no coincide con la comprometida (etapa 6).
    faults.dealers_sending_bad_rows = {1, 2, 3};
    faults.avss_participant_faults.bad_row_receivers = {5, 6, 7};

    // P_5-P_7 rechazan su fila (hon_d = 0) y no mandan Echo, pero el FRI pasó:
    // conservan los compromisos y obtienen su share con los Echo de los demás.
    // Las 13 shares globales honestas deben estar sobre un mismo polinomio.
    return run_scenario(
        "Three Dealers send wrong private rows to three honest parties",
        faults,
        {1, 2, 3, 4});
}
