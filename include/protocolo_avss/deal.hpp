#ifndef DEAL_H
#define DEAL_H

#include <vector>
#include <cstddef>
#include <cstdint>
#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/polynomial.hpp"
#include "protocolo_avss/auxiliares/merkle.hpp"
#include "protocolo_avss/auxiliares/fri_bivariate.hpp"
#include "protocolo_avss/auxiliares/transcript.hpp"

/*
 * Cómo demuestra el Dealer que psi = phi + alpha r es de grado <= t en X y en Y.
 *
 * Exact: publica psi entero (n x n valores) y cada participante comprueba
 *   que TODAS las filas y columnas son de grado <= t. Garantía exacta (el
 *   Dealer solo engaña con probabilidad ~ 1/p) y es lo más barato mientras n
 *   sea pequeño: con n = 16, 4 KB frente a 39 KB del FRI.
 * Fri:   FRI bivariado [ABN23, Sec. 7.3] (el del paper). La prueba crece como
 *   polylog(n) en lugar de n^2: solo compensa con n grande (medido: la prueba
 *   FRI sigue siendo mayor que psi entero hasta n = 256). Garantiza que psi
 *   está CERCA del código, por eso GetShare decodifica (etapa 5).
 * ψ entero no revela phi: r es aleatorio y lo tapa por completo (y con n
 * pequeño el FRI ya abre casi todo psi de todos modos).
 */
enum class ProximityMode : uint8_t { Exact = 0, Fri = 1 };

// Por debajo de este n se usa Exact por defecto (ver Registro, cambio 10).
inline constexpr size_t FRI_MIN_PARTICIPANTS = 512;
ProximityMode default_proximity_mode(size_t n);
const char* proximity_mode_name(ProximityMode mode);

/*
 * Contexto de una instancia de AVSS (etapa 1). Cada participante lo conoce
 * por su cuenta: session_id lo fija la ejecución (p. ej. el DKG) y
 * dealer_index es quien envía el Deal (en red, lo da el canal autenticado,
 * no el mensaje). Entra en el transcript de Fiat–Shamir: un Deal y su
 * prueba solo valen para esta sesión y este Dealer.
 */
struct AvssSessionContext {
    std::vector<uint8_t> session_id;
    size_t dealer_index = 0;  // 0-based
    // Modo de la prueba de proximidad: lo fija el sistema, no el Dealer, y
    // entra en el transcript (un Deal de un modo no vale en el otro).
    ProximityMode proximity = ProximityMode::Exact;
};

/*
 * Datos públicos difundidos a todos los participantes (etapa 3).
 *
 * Respecto al paper (Fig. 1, línea 15) y al código de Lyna se han quitado
 * los compromisos de COLUMNA c_r(X,i), c_psi(X,i) y la raíz c_psi construida
 * sobre ellos: ningún participante los comprobaba, y en el paper solo sirven
 * para Recover (PC.Open), que no está implementado. La prueba de proximidad
 * se hace directamente sobre los árboles de FILA c_psi_Y, que son
 * exactamente los que cada participante comprueba con su fila y con los Echo.
 *
 * Etapa 4: en lugar de una única raíz c_phi (que nadie podía abrir valor a
 * valor) se publican las raíces de las filas de A, c_phi_Y, igual que las de
 * r. Así cada valor a_{j,i} que viaja en un Echo se comprueba contra un
 * compromiso fijado ANTES de alpha.
 */
struct BroadcastMessage {
    std::vector<Commitment> c_phi_Y; // c_phi(x_i, Y): filas de A = phi
    std::vector<Commitment> c_r_Y;   // c_r(x_i, Y): filas de r
    // Modo Fri:
    std::vector<Commitment> c_psi_Y; // c_psi(x_i, Y): filas de psi = phi + alpha r
    FriProof pi;                     // FRI bivariado: psi cerca de RS[n,t+1] (x) RS[n,t+1]
    // Modo Exact (cambio 10): psi entero, psi[i][j] = psi(x_i, x_j). Las raíces
    // de sus filas las calcula cada participante.
    std::vector<std::vector<FieldElement>> psi;
};

// Partes privadas destinadas a cada P_i.
struct PrivateMessage {
    std::vector<FieldElement> a_i; // a_{i,j} = phi(x_i, x_j)
    std::vector<FieldElement> b_i; // b_{i,j} = r(x_i, x_j)
};

struct DealResult {
    BroadcastMessage broadcast_data;          // mensaje público
    std::vector<PrivateMessage> private_data; // un mensaje privado por participante
};

/*
 * Dealer. Los puntos públicos son siempre x_i = omega^i (make_evaluation_points(n)),
 * así que n debe ser potencia de 2, t+1 potencia de 2 y t+1 <= n.
 */
DealResult run_deal(
    const FieldElement& secret,
    size_t n,
    size_t t,
    const AvssSessionContext& ctx
);

// Consultas del FRI del AVSS: error <= 2^-SYSTEM_SECURITY_BITS (paper, ec. 27).
size_t avss_fri_query_count(size_t n, size_t t);

/*
 * Transcript de Fiat–Shamir de una instancia de AVSS. Lo arrancan igual el
 * Dealer y cada participante, y absorbe el enunciado público: etiqueta del
 * protocolo, session_id, dealer_index, n, t, p y los n puntos x_i.
 */
Transcript start_avss_transcript(
    const AvssSessionContext& ctx,
    size_t n,
    size_t t,
    const std::vector<FieldElement>& x_coords
);

/*
 * alpha [paper: alpha = H(c_r(x_1,Y) || ... || c_r(x_n,Y) || c_phi)].
 * Absorbe en el transcript lo que el Dealer compromete ANTES de alpha
 * (las filas de phi y de r) y saca alpha como reto, distinto de 0 (cambio 12):
 * psi = phi + alpha r solo oculta phi si alpha != 0.
 */
FieldElement derive_alpha(
    Transcript& tr,
    const std::vector<Commitment>& c_phi_Y,
    const std::vector<Commitment>& c_r_Y
);

/* Absorbe los compromisos de las filas de psi (calculados DESPUÉS de alpha). */
void absorb_psi_commitments(
    Transcript& tr,
    const std::vector<Commitment>& c_psi_Y
);

#endif // DEAL_H
