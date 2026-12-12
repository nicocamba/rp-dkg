#ifndef DKG_PROTOCOL_H
#define DKG_PROTOCOL_H

#include <cstddef>
#include <string>
#include <vector>

#include "avss.hpp"
#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

struct DKGResult {
    bool success = false;
    NTL::ZZ prime;
    std::vector<std::size_t> accepted_dealers;
    std::vector<std::size_t> rejected_dealers;
    std::vector<FieldElement> global_shares;
    bool reconstruction_matches_secret = false;
    std::string error;
};

/* Escenario DKG para activar fallos de Dealer y/o de emisor AVSS. */
struct DKGFaultPlan {
    std::vector<std::size_t> byzantine_party_ids;
    std::vector<std::size_t> dealers_with_invalid_proof;
    // Etapa 6: Dealers que mandan una fila privada mala a las parties de
    // avss_participant_faults.bad_row_receivers (para los demás Dealers no se aplica).
    std::vector<std::size_t> dealers_sending_bad_rows;
    AVSSFaultPlan avss_participant_faults;
};

/*
 * Simula el DKG secuencial del documento: cada party inicia AVSS como Dealer
 * y se detiene al aceptar t+1 Dealers.
 */
/*
 * `mode`: prueba de proximidad de cada AVSS (cambio 10). Por defecto, la que
 * corresponde a SYSTEM_PARTICIPANTS (exacta con n pequeño).
 */
DKGResult run_dkg(
    const DKGFaultPlan& faults = {},
    ProximityMode mode = default_proximity_mode(SYSTEM_PARTICIPANTS));

#endif // DKG_PROTOCOL_H
