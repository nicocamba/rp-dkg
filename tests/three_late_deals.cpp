#include "test_support.hpp"

int main() {
    DKGFaultPlan faults;
    // Red asíncrona: P_5, P_6 y P_7 reciben el Deal DESPUÉS de los Echo de
    // los demás (etapa 6). Antes esos Echo se tiraban y no se recuperaban.
    faults.avss_participant_faults.late_deal_receivers = {5, 6, 7};

    // Deben guardar los Echo, verificarlos al llegar el Deal, mandar los suyos
    // y terminar con su share correcta en las cuatro instancias de AVSS.
    return run_scenario(
        "Three parties receive the Deal after the Echo phase",
        faults,
        {1, 2, 3, 4});
}
