#ifndef AVSS_PROTOCOL_H
#define AVSS_PROTOCOL_H

#include <string>
#include <cstddef>
#include <vector>

#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/deal.hpp"

/* Resultado del AVSS ejecutado en el simulador local. */
struct AVSSResult {
    bool success = false;
    NTL::ZZ prime;
    std::vector<FieldElement> shares;
    bool reconstruction_matches_secret = false;
    std::string error;
};

/*
 * Fallos de simulación para pruebas. Los identificadores de party son 1-based.
 * Se alteran/omiten mensajes al entregarlos; el código matemático de AVSS
 * continúa verificando lo que recibe sin atajos.
 */
struct AVSSFaultPlan {
    bool corrupt_dealer_proximity_proof = false;
    std::vector<std::size_t> echo_withholders;
    std::vector<std::size_t> forged_echo_senders;
    std::vector<std::size_t> equivocating_echo_senders;
    std::vector<std::size_t> premature_ready_senders;
    std::vector<std::size_t> duplicate_ready_senders;
    // Etapa 6. El Dealer manda a estas parties una fila privada que no es la
    // comprometida (quedan con hon_d = 0 y deben obtener su share de los Echo).
    std::vector<std::size_t> bad_row_receivers;
    // Etapa 6. Estas parties reciben el Deal DESPUÉS de los Echo de las demás
    // (red asíncrona): deben guardar esos Echo y verificarlos al llegar el Deal.
    std::vector<std::size_t> late_deal_receivers;
};

/*
 * Ejecuta una instancia completa de AVSS con los parámetros de demostración.
 * No recibe argumentos: el Dealer genera internamente un secreto aleatorio.
 * Si el Dealer es rechazado o algún participante no completa GetShare,
 * devuelve success=false, shares vacías y una descripción del error.
 */
AVSSResult run_avss();

/*
 * Ejecuta AVSS usando el secreto que aporta un Dealer concreto, dentro de la
 * sesión `ctx` (session_id + índice del Dealer; entra en Fiat–Shamir).
 */
AVSSResult run_avss_with_secret(
    const FieldElement& dealer_secret,
    const AvssSessionContext& ctx,
    const AVSSFaultPlan& faults = {});

/*
 * Identificador de sesión aleatorio de 16 bytes (fuente: el generador de NTL,
 * sembrado con la entropía del sistema en init_field). En una red real lo
 * acordarían las parties antes de empezar.
 */
std::vector<uint8_t> new_session_id();

#endif // AVSS_PROTOCOL_H
