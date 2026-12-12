#ifndef GETSHARE_H
#define GETSHARE_H

#include <vector>
#include <optional>
#include <cstddef>

#include "protocolo_avss/auxiliares/polynomial.hpp"
#include "protocolo_avss/deal.hpp"

/* 
 * Estructura del mensaje que P_i difunde a P_j
 * Contiene los subshares y sus pruebas.
 */
struct EchoMessage {
    // Sin campo de emisor (etapa 6): el emisor lo da el canal autenticado.
    FieldElement a_ij; // a_{i,j} = \phi(x_i, x_j)
    FieldElement b_ij; // b_{i,j} = r(x_i, x_j)
    MerklePath path_phi; // prueba que conecta la hoja a_{i,j} con c_phi_Y[i] (etapa 4)
    MerklePath path_r; // prueba que conecta las hojas b_{i,j} con c_r_Y[i]
    MerklePath path_psi; // prueba que conecta las hojas psi(x_i, x_j) con c_psi_Y[i]
};

 /*
 * Estructura de un par (a,b)_{j,i}, verificado y validado 
 * por P_i tras recibir el subshare de P_j.
 * Así, P_i reúne en V dos columnas: 
 * V_phi = {a_{1,i}, a_{2,i}, ..., a_{n,i}} 
 * V_r = {b_{1,i}, b_{2,i}, ..., b_{n,i}} 
 */
struct ValidPair {
    size_t from_index; // índice de P_j
    FieldElement a_ji; // phi(x_j, x_i)
    FieldElement b_ji; // r(x_j, x_i)
};

/*
 * Estructura con el resultado final del protocolo GetShare:
 * Para cada P_i, sus polinomios univariados locales de grado t en X
 * phi(X,x_i) y r(X,x_i), obtenidos de V_phi y V_r: interpolando t+1 valores
 * en modo exacto, decodificando (Berlekamp–Welch, etapa 5) en modo FRI.
 * Por tanto, phi(0,x_i) y r(0,x_i) son los secretos locales de P_i 
 */
struct GetShareResult {
    Uni_Poly phi_share; // phi(X,x_i)
    Uni_Poly r_share;  // r(X,x_i)
};

/*
 * Estado local completo de un P_i durante el protocolo AVSS 
*/
struct ParticipantState {
    // Parámetros de identidad
    size_t my_index;
    size_t n_Pi;
    size_t threshold;
    std::vector<FieldElement> x_coords; // omega^0..omega^(n-1), fijados por n
    // Sesión y Dealer de esta instancia (etapa 1): los pone el propio
    // participante, no el mensaje del Dealer.
    AvssSessionContext ctx;

    // Datos recibidos del algoritmo Deal
    bool deal_received = false; // el Deal ya llegó (se procesa una sola vez)
    bool deal_verified = false; // el FRI pasó y los compromisos están guardados
    bool hon_d; 
    FieldElement alpha; 

    // Fase Echo
    std::vector<ValidPair> V; 
    // Asegura que haya una contribución de cada P_i para lograr
    // una interpolación correcta y sin duplicados
    std::vector<bool> seen_echo;
    // Echo llegados antes que el Deal (etapa 6): uno por emisor.
    std::vector<std::optional<EchoMessage>> pending_echo;

    // Fase Ready
    size_t ready_count;
    bool ready_sent;
    std::vector<bool> rdy_counted;

    // Compromisos públicos
    std::vector<Commitment> c_phi_Y; // raíces de las filas phi(x_j, Y)
    std::vector<Commitment> c_r_Y; // raíces de las filas r(x_j, Y)
    std::vector<Commitment> c_psi_Y; // raíces de las filas psi(x_j, Y)
};

/*
 * Número mínimo de participantes según el modo (cambio 12):
 *  - modo exacto: 3t+1, como en el paper. Ningún valor erróneo entra en V,
 *    así que GetShare interpola t+1 valores (Fig. 2 tal cual);
 *  - modo FRI: 4t+1 (etapa 5). El FRI deja pasar unos pocos valores
 *    erróneos y GetShare tiene que decodificar con 2t+1 valores que coincidan.
 */
size_t min_participants(size_t threshold, ProximityMode mode);

// Inicializa el estado de un P_i. Exige n >= min_participants(t, ctx.proximity).
ParticipantState init_participant(
    size_t my_index,
    size_t n_Pi,
    size_t threshold,
    const AvssSessionContext& ctx
);

/* Respuesta a recibir el Deal. */
struct DealResponse {
    // Echo para cada P_j, j != i, en orden de j (vacío si hon_d = 0).
    std::vector<EchoMessage> echoes;
    // true si los Echo guardados en el buffer completan el umbral de Ready.
    bool send_ready = false;
};

/*
 * Procesa el mensaje enviado por el Dealer (solo la primera vez):
 * 1) verifica la prueba de proximidad (modo exacto: psi entero es de grado
 *    <= t en X y en Y; modo FRI: el FRI bivariado sobre c_psi_Y); si falla,
 *    rechaza el Deal entero;
 * 2) si pasa, guarda los compromisos (para poder verificar Echo);
 * 3) comprueba la fila privada: que a_i, b_i y a_i + alpha b_i coinciden con
 *    sus compromisos y, en modo FRI, que a_i y b_i son de grado <= t (etapa 5).
 * Si todo es válido, pone hon_d a true y genera mensajes Echo para los demás.
 * Si solo falla la fila privada, hon_d queda en false y no manda Echo, pero
 * puede obtener su share con los Echo de los demás.
 * Al final verifica los Echo que llegaron antes que el Deal (etapa 6).
 */
DealResponse receive_deal(
    ParticipantState& state,
    const BroadcastMessage& broadcast,
    const PrivateMessage& my_share
);

/*
 * La ejecuta P_i al recibir un mensaje Echo de P_j. `sender` = j lo da el
 * canal autenticado (etapa 6), no el mensaje.
 * Si el Deal aún no ha llegado, guarda el Echo (uno por emisor).
 * Si no, verifica las tres rutas Merkle (a, b, a + alpha b) y, si son
 * válidas, añade la contribución a V y marca a P_j como visto.
 * Devuelve true si debe enviarse el mensaje Ready: al alcanzar |V| >= 2t+1
 * en modo exacto (paper) o |V| >= n - t en modo FRI (etapa 5).
 */
bool receive_echo(
    ParticipantState& state,
    size_t sender,
    const EchoMessage& echo
);

/*
 * Procesa un mensaje Ready.
 * Incrementa el contador y devuelve true si
 * se han recibido al menos t+1 Ready y debe enviar su propio Ready.
 */
bool receive_rdy(
    ParticipantState& state,
    size_t from_index
);

/*
 * Reconstruye el share del participante. Exige >= 2t+1 Ready.
 *  - Modo exacto (cambio 12): interpola los t+1 primeros valores de V
 *    (paper, Fig. 2 l.21-22); todos son correctos.
 *  - Modo FRI (etapa 5): decodifica con TODO V (Berlekamp–Welch en línea) y
 *    devuelve phi(X,x_i) y r(X,x_i) solo si coinciden con >= 2t+1 valores.
 * Si aún no hay bastantes valores, devuelve nullopt (esperar más Echo).
 */
std::optional<GetShareResult> reconstruct(
    const ParticipantState& state
);



#endif /*
 * Estructura con el tiempo de ejecución y el número de
 * hashes del algoritmo GetShare.
 */
