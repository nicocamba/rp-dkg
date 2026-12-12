#include "dkg.hpp"

#include <algorithm>
#include <NTL/ZZ_pX.h>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include "avss.hpp"
#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/reed_solomon.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

DKGResult failure(const std::string& reason) {
    DKGResult result;
    result.error = reason;
    return result;
}

bool contains_party_id(const std::vector<std::size_t>& party_ids, std::size_t id) {
    return std::find(party_ids.begin(), party_ids.end(), id) != party_ids.end();
}

} // namespace

DKGResult run_dkg(const DKGFaultPlan& faults, ProximityMode mode) {
    try {
        // Todos los AVSS de esta instancia comparten el mismo campo y los mismos puntos.
        init_field(system_prime());
        std::cout << "[DKG] System parameters: n=" << SYSTEM_PARTICIPANTS
                  << ", t=" << SYSTEM_THRESHOLD
                  << ", p=" << system_prime() << "\n";

        DKGResult result;
        result.prime = system_prime();
        // Inicialmente, cada party tiene la share aditiva cero; se sumará
        // una evaluación por cada Dealer cuyo AVSS termine correctamente.
        result.global_shares.resize(SYSTEM_PARTICIPANTS);
        for (auto& share : result.global_shares)
            NTL::conv(share, 0L);

        FieldElement global_secret;
        NTL::conv(global_secret, 0L);
        const auto x_coords = make_evaluation_points(SYSTEM_PARTICIPANTS);
        // Identificador de esta ejecución del DKG: cada AVSS se liga a él y
        // a su Dealer, así que un Deal no vale en otra sesión ni para otro Dealer.
        const std::vector<uint8_t> dkg_session_id = new_session_id();
        const std::size_t dealers_needed = SYSTEM_THRESHOLD + 1;
        std::cout << "[DKG] Need " << dealers_needed
                  << " accepted Dealers (t+1) before forming the global key.\n";

        // Este primer modelo recorre los candidatos secuencialmente y para
        // en cuanto reúne el quórum de Dealers aceptados por AVSS.
        for (std::size_t dealer = 0;
             dealer < SYSTEM_PARTICIPANTS &&
             result.accepted_dealers.size() < dealers_needed;
             ++dealer) {
            std::cout << "\n[DKG] P_" << dealer + 1
                      << " becomes a Dealer and samples s_i in F_p (value kept private).\n";
            const FieldElement dealer_secret = random_element();
            std::cout << "[DKG] Starting the complete AVSS instance for P_"
                      << dealer + 1 << ".\n";
            AVSSFaultPlan avss_faults = faults.avss_participant_faults;
            avss_faults.corrupt_dealer_proximity_proof =
                avss_faults.corrupt_dealer_proximity_proof ||
                contains_party_id(faults.dealers_with_invalid_proof, dealer + 1);
            if (!contains_party_id(faults.dealers_sending_bad_rows, dealer + 1))
                avss_faults.bad_row_receivers.clear();
            AvssSessionContext ctx;
            ctx.session_id = dkg_session_id;
            ctx.dealer_index = dealer;
            ctx.proximity = mode;
            const AVSSResult avss = run_avss_with_secret(dealer_secret, ctx, avss_faults);

            if (!avss.success || avss.shares.size() != SYSTEM_PARTICIPANTS) {
                result.rejected_dealers.push_back(dealer + 1);
                std::cout << "[DKG] P_" << dealer + 1
                          << " is not counted: its AVSS did not return n shares.\n";
                continue;
            }

            // Un Dealer solo cuenta después de que todos los pasos AVSS
            // tengan éxito; entonces sigma_j += s_{i,j} en F_p para cada party j.
            result.accepted_dealers.push_back(dealer + 1);
            global_secret += dealer_secret;
            for (std::size_t party = 0; party < SYSTEM_PARTICIPANTS; ++party)
                result.global_shares[party] += avss.shares[party];
            std::cout << "[DKG] P_" << dealer + 1 << " accepted ("
                      << result.accepted_dealers.size() << "/"
                      << dealers_needed << "). Added s_i to the hidden global-secret check\n"
                      << "       and added its AVSS share to every party's running sum.\n";
        }

        if (result.accepted_dealers.size() < dealers_needed) {
            result.global_shares.clear();
            result.error = "DKG stopped: fewer than t+1 Dealers completed AVSS.";
            std::cout << "[DKG] Abort: the required t+1 accepted Dealers were not reached.\n";
            return result;
        }

        std::cout << "\n[DKG] Quorum reached. Each party now holds the sum of its shares\n"
                  << "       from the accepted Dealers; stopping the Dealer loop.\n";
        // El oráculo de prueba solo usa shares de parties declaradas honestas;
        // las salidas locales Byzantine no sirven para verificar consistencia.
        std::vector<FieldElement> honest_x_coords;
        std::vector<FieldElement> honest_global_shares;
        for (std::size_t party = 0; party < SYSTEM_PARTICIPANTS; ++party) {
            if (contains_party_id(faults.byzantine_party_ids, party + 1))
                continue;
            honest_x_coords.push_back(x_coords[party]);
            honest_global_shares.push_back(result.global_shares[party]);
        }
        if (honest_global_shares.size() < SYSTEM_THRESHOLD + 1) {
            result.global_shares.clear();
            result.error = "DKG stopped: fewer than t+1 modeled honest parties remain for verification.";
            std::cout << "[DKG] Verification cannot run: fewer than t+1 honest shares.\n";
            return result;
        }

        // Etapa 6: TODAS las shares globales honestas deben estar sobre un
        // mismo polinomio de grado t (no basta con que t+1 de ellas den el
        // secreto: una share honesta errónea pasaría desapercibida).
        if (!rs_is_codeword(honest_x_coords, honest_global_shares, SYSTEM_THRESHOLD)) {
            result.global_shares.clear();
            result.error = "DKG stopped: honest global shares are not on one degree-t polynomial.";
            std::cout << "[DKG] Verification failed: honest global shares are inconsistent.\n";
            return result;
        }
        std::cout << "[DKG] All " << honest_global_shares.size()
                  << " honest global shares lie on one degree-t polynomial.\n";
        std::cout << "[DKG] Interpolating t+1 global shares from modeled honest parties at x=0.\n";
        // Por linealidad, la constante del polinomio suma es la suma de las
        // constantes de cada polinomio AVSS: S = sum_i s_i.
        const FieldElement reconstructed_secret = interpolate_at_zero(
            honest_x_coords, honest_global_shares, SYSTEM_THRESHOLD + 1);
        if (reconstructed_secret != global_secret) {
            result.global_shares.clear();
            result.error = "DKG stopped: global shares do not reconstruct the sum of dealer secrets.";
            std::cout << "[DKG] Verification failed: reconstruction differs from sum_i s_i.\n";
            return result;
        }

        result.reconstruction_matches_secret = true;
        result.success = true;
        std::cout << "[DKG] Verification passed: reconstructed secret equals sum_i s_i.\n";
        return result;
    } catch (const std::exception& error) {
        return failure(std::string("DKG stopped with an internal error: ") + error.what());
    }
}
