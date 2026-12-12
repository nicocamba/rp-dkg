#include "avss.hpp"

#include <algorithm>
#include <NTL/ZZ.h>
#include <NTL/ZZ_pX.h>
#include <iostream>
#include <stdexcept>
#include <utility>

#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

AVSSResult failure(const std::string& reason) {
    AVSSResult result;
    result.error = reason;
    return result;
}

bool contains_party_id(const std::vector<std::size_t>& party_ids, std::size_t id) {
    return std::find(party_ids.begin(), party_ids.end(), id) != party_ids.end();
}

} // namespace

AVSSResult run_avss() {
    try {
        init_field(system_prime());
        std::cout << "[AVSS] Dealer samples a random secret in the fixed field (value kept private).\n";
        AvssSessionContext ctx;
        ctx.session_id = new_session_id();
        ctx.dealer_index = 0;
        ctx.proximity = default_proximity_mode(SYSTEM_PARTICIPANTS);
        return run_avss_with_secret(random_element(), ctx);
    } catch (const std::exception& error) {
        return failure(std::string("AVSS stopped with an internal error: ") + error.what());
    }
}

std::vector<uint8_t> new_session_id() {
    std::vector<uint8_t> id(16);
    const NTL::ZZ z = NTL::RandomBits_ZZ(128);
    NTL::BytesFromZZ(id.data(), z, static_cast<long>(id.size()));
    return id;
}

AVSSResult run_avss_with_secret(
    const FieldElement& dealer_secret,
    const AvssSessionContext& ctx,
    const AVSSFaultPlan& faults
) {
    try {
        if (SYSTEM_PARTICIPANTS < min_participants(SYSTEM_THRESHOLD, ctx.proximity))
            return failure("Invalid AVSS demonstration parameters.");

        const NTL::ZZ prime = system_prime();
        init_field(prime);
        const std::vector<FieldElement> x_coords = make_evaluation_points(SYSTEM_PARTICIPANTS);
        std::cout << "[AVSS] Field ready: p=" << prime << ", n=" << SYSTEM_PARTICIPANTS
                  << ", t=" << SYSTEM_THRESHOLD << ".\n";

        // Deal crea phi con phi(0,0)=s, su máscara r, sus evaluaciones A/B,
        // los compromisos Merkle, el desafío alpha, psi=phi+alpha*r,
        // la prueba de proximidad (psi entero o FRI) y los mensajes.
        std::cout << "[AVSS] Deal: constructing polynomials, commitments, "
                  << proximity_mode_name(ctx.proximity) << " proximity proof, and messages.\n";
        DealResult deal = run_deal(
            dealer_secret, SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD, ctx);
        FieldElement one;
        NTL::conv(one, 1L);
        if (faults.corrupt_dealer_proximity_proof) {
            if (ctx.proximity == ProximityMode::Exact) {
                // Ataque de prueba: un solo valor de psi deja de estar en el
                // código; la comprobación exacta lo detecta siempre.
                deal.broadcast_data.psi[0][0] += one;
                std::cout << "[AVSS fault] Dealer altered one value of the published psi.\n";
            } else {
                // Ataque de prueba: cambia el valor final beta del FRI tras generar
                // la prueba; ninguna consulta pliega a ese valor y el Deal se rechaza.
                deal.broadcast_data.pi.final_value += one;
                std::cout << "[AVSS fault] Dealer altered the final value of its FRI proof.\n";
            }
        }
        std::cout << "[AVSS] Deal created; each participant now verifies its private row and public data.\n";

        std::size_t bad_rows = 0;
        for (const std::size_t party_id : faults.bad_row_receivers) {
            if (party_id < 1 || party_id > SYSTEM_PARTICIPANTS)
                continue;
            // Ataque de prueba: el Dealer manda a P_id una fila de A que no
            // coincide con la comprometida. P_id la rechaza (hon_d = 0), no
            // manda Echo, y debe obtener su share con los Echo de los demás.
            deal.private_data[party_id - 1].a_i[0] += one;
            ++bad_rows;
        }
        if (bad_rows != 0)
            std::cout << "[AVSS fault] Dealer sent a wrong private row to " << bad_rows << " parties.\n";

        std::vector<ParticipantState> participants;
        participants.reserve(SYSTEM_PARTICIPANTS);
        for (std::size_t i = 0; i < SYSTEM_PARTICIPANTS; ++i) {
            participants.push_back(
                init_participant(i, SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD, ctx));
        }

        std::vector<std::vector<EchoMessage>> echoes(SYSTEM_PARTICIPANTS);

        // RDY temprano se inyecta antes de procesar Echo: representa el orden
        // real en que un Byzantine puede enviar Ready sin haber cumplido |V|>=n-t.
        std::vector<bool> ready_to_send(SYSTEM_PARTICIPANTS, false);
        std::size_t ignored_duplicate_rdys = 0;
        for (const std::size_t party_id : faults.premature_ready_senders) {
            if (party_id < 1 || party_id > SYSTEM_PARTICIPANTS)
                continue;
            const std::size_t sender = party_id - 1;
            participants[sender].ready_sent = true;
            for (std::size_t receiver = 0; receiver < SYSTEM_PARTICIPANTS; ++receiver) {
                receive_rdy(participants[receiver], sender);
                if (contains_party_id(faults.duplicate_ready_senders, party_id) &&
                    !receive_rdy(participants[receiver], sender)) {
                    ++ignored_duplicate_rdys;
                }
            }
            std::cout << "[AVSS fault] P_" << party_id
                      << " sent RDY before processing Echo.\n";
        }
        if (ignored_duplicate_rdys != 0)
            std::cout << "[AVSS fault] Ignored " << ignored_duplicate_rdys
                      << " duplicate premature RDY deliveries.\n";

        // Entrega el Deal a P_i. Devuelve false si P_i rechaza el Deal público
        // (FRI o formato): entonces todos lo rechazan, porque el mensaje
        // público es el mismo para todos. Si solo falla su fila privada,
        // P_i sigue (hon_d = 0) y obtendrá su share con los Echo de los demás.
        auto deliver_deal = [&](std::size_t i) {
            DealResponse response = receive_deal(
                participants[i], deal.broadcast_data, deal.private_data[i]);
            if (!participants[i].deal_verified)
                return false;
            echoes[i] = std::move(response.echoes);
            if (response.send_ready)
                ready_to_send[i] = true;
            if (!participants[i].hon_d)
                std::cout << "[AVSS] P_" << i + 1
                          << " rejected its private row (hon_d = 0); it sends no Echo"
                             " and will take its share from the others' Echo.\n";
            return true;
        };

        // Rutea los Echo de un emisor. Un receptor añade (a_ij,b_ij) a V solo
        // tras validar sus tres caminos Merkle: a_ij, b_ij y a_ij+alpha*b_ij.
        // El emisor lo da el canal (aquí, el índice `sender`), no el mensaje.
        std::size_t withheld_echoes = 0;
        std::size_t corrupted_echoes = 0;
        auto route_echoes_from = [&](std::size_t sender) {
            if (echoes[sender].empty())
                return;  // hon_d = 0: no manda Echo
            std::size_t echo_index = 0;
            for (std::size_t receiver = 0; receiver < SYSTEM_PARTICIPANTS; ++receiver) {
                if (receiver == sender)
                    continue;

                // Cada Echo se rutea de forma independiente, lo que permite
                // simular omisión o equivocation por receptor.
                EchoMessage delivered = echoes[sender][echo_index++];
                const std::size_t sender_id = sender + 1;
                const std::size_t receiver_id = receiver + 1;
                if (contains_party_id(faults.echo_withholders, sender_id)) {
                    ++withheld_echoes;
                    continue;
                }

                const bool forge_for_all = contains_party_id(
                    faults.forged_echo_senders, sender_id);
                const bool equivocate_to_receiver =
                    contains_party_id(faults.equivocating_echo_senders, sender_id) &&
                    receiver_id % 2 == 0;
                if (forge_for_all || equivocate_to_receiver) {
                    // Modificar a_ij rompe su ruta en c_phi_Y y la de psi;
                    // el receptor debe descartar este Echo al verificar Merkle.
                    delivered.a_ij += one;
                    ++corrupted_echoes;
                }

                if (receive_echo(participants[receiver], sender, delivered))
                    ready_to_send[receiver] = true;
            }
        };

        // 1) Deal a quienes lo reciben a tiempo. 2) Sus Echo: quien aún no
        // tiene el Deal los guarda. 3) Deal tardío (procesa los Echo guardados)
        // y sus Echo.
        auto is_late = [&](std::size_t i) {
            return contains_party_id(faults.late_deal_receivers, i + 1);
        };
        auto reject = [&](std::size_t i) {
            std::cout << "[AVSS] P_" << i + 1
                      << " rejected the Dealer's Deal during verification.\n";
            return failure(
                "Dealer rejected by participant P_" + std::to_string(i + 1) +
                " during Deal verification (proximity proof or public data).");
        };
        for (std::size_t i = 0; i < SYSTEM_PARTICIPANTS; ++i)
            if (!is_late(i) && !deliver_deal(i))
                return reject(i);
        std::cout << "[AVSS] Participants verified the Deal; Echo: routing messages and checking their Merkle openings.\n";
        for (std::size_t sender = 0; sender < SYSTEM_PARTICIPANTS; ++sender)
            if (!is_late(sender))
                route_echoes_from(sender);
        for (std::size_t i = 0; i < SYSTEM_PARTICIPANTS; ++i) {
            if (!is_late(i))
                continue;
            if (!deliver_deal(i))
                return reject(i);
            std::cout << "[AVSS fault] P_" << i + 1
                      << " received the Deal after the Echo phase; buffered Echo verified now ("
                      << participants[i].V.size() << " valid values in V).\n";
            route_echoes_from(i);
        }

        for (std::size_t i = 0; i < SYSTEM_PARTICIPANTS; ++i) {
            if (participants[i].hon_d && echoes[i].size() != SYSTEM_PARTICIPANTS - 1)
                return failure(
                    "Participant P_" + std::to_string(i + 1) +
                    " did not produce all expected Echo messages.");
        }
        std::size_t validated_echoes = 0;
        for (const auto& participant : participants)
            validated_echoes += participant.V.size() - (participant.hon_d ? 1 : 0); // excluye el valor propio
        std::cout << "[AVSS] Echo processing complete: " << validated_echoes
                  << " peer openings were accepted.\n";
        if (withheld_echoes != 0 || corrupted_echoes != 0)
            std::cout << "[AVSS fault] Echo deliveries withheld=" << withheld_echoes
                      << ", corrupted=" << corrupted_echoes << ".\n";

        // Propaga Ready por rondas. Cada participante retransmite como máximo
        // una vez; receive_rdy deduplica emisores y aplica el umbral del protocolo.
        const std::size_t echo_ready_count = static_cast<std::size_t>(
            std::count(ready_to_send.begin(), ready_to_send.end(), true));
        std::cout << "[AVSS] Ready: " << echo_ready_count
                  << " parties crossed the Echo threshold |V|>=n-t and emitted RDY.\n";
        std::size_t ready_round = 0;
        while (true) {
            std::vector<bool> next_ready(SYSTEM_PARTICIPANTS, false);
            bool any_ready_sent = false;
            std::size_t ready_broadcasters = 0;
            std::size_t newly_ready = 0;
            std::size_t ignored_round_duplicates = 0;

            for (std::size_t sender = 0; sender < SYSTEM_PARTICIPANTS; ++sender) {
                if (!ready_to_send[sender])
                    continue;
                any_ready_sent = true;
                ++ready_broadcasters;

                for (std::size_t receiver = 0; receiver < SYSTEM_PARTICIPANTS; ++receiver) {
                    if (receive_rdy(participants[receiver], sender))
                        next_ready[receiver] = true;
                    if (contains_party_id(faults.duplicate_ready_senders, sender + 1) &&
                        !receive_rdy(participants[receiver], sender)) {
                        // receive_rdy deduplica por emisor; el duplicado no altera el quórum.
                        ++ignored_round_duplicates;
                    }
                }
            }

            if (!any_ready_sent)
                break;
            ++ready_round;
            for (const bool will_broadcast : next_ready)
                newly_ready += will_broadcast ? 1 : 0;
            std::cout << "[AVSS] Ready round " << ready_round << ": "
                      << ready_broadcasters << " parties broadcast RDY; "
                      << newly_ready << " new parties will rebroadcast in the next round.\n";
            if (ignored_round_duplicates != 0)
                std::cout << "[AVSS fault] Ignored " << ignored_round_duplicates
                          << " duplicate RDY deliveries in this round.\n";
            ready_to_send = std::move(next_ready);
        }
        std::cout << "[AVSS] Ready propagation finished; participants attempt GetShare.\n";

        // GetShare decodifica, para cada Pi, todos los valores phi(x_j,x_i)
        // de V (Berlekamp–Welch). Así obtiene phi(X,x_i) y lo evalúa en X=0.
        AVSSResult result;
        result.prime = prime;
        result.shares.reserve(SYSTEM_PARTICIPANTS);
        FieldElement zero;
        NTL::conv(zero, 0L);

        for (std::size_t i = 0; i < SYSTEM_PARTICIPANTS; ++i) {
            const auto local = reconstruct(participants[i]);
            if (!local) {
                return failure(
                    "AVSS stopped: participant P_" + std::to_string(i + 1) +
                    " could not complete GetShare (insufficient verified Echo/Ready messages).");
            }

            FieldElement share;
            NTL::eval(share, local->phi_share, zero);
            result.shares.push_back(share);
            std::cout << "[AVSS] P_" << i + 1 << " derived its private AVSS share.\n";
        }

        // Comprobación local del simulador: la salida de shares debe abrir
        // el mismo secreto que muestreó el Dealer. El secreto no forma parte
        // del resultado que recibe DKG.
        const FieldElement reconstructed_secret = interpolate_at_zero(
            x_coords, result.shares, SYSTEM_THRESHOLD + 1);
        if (reconstructed_secret != dealer_secret) {
            return failure(
                "AVSS stopped: reconstructed dealer secret does not match the sampled secret.");
        }

        result.reconstruction_matches_secret = true;
        result.success = true;
        std::cout << "[AVSS] Local consistency check passed: t+1 shares recover the Dealer secret.\n";
        return result;
    } catch (const std::exception& error) {
        return failure(std::string("AVSS stopped with an internal error: ") + error.what());
    }
}
