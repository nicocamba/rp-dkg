#include "protocolo_avss/getshare.hpp"
#include <NTL/ZZ_p.h>
#include <NTL/ZZ_pX.h>
#include <NTL/vec_ZZ_p.h>
#include <stdexcept>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/reed_solomon.hpp"

size_t min_participants(size_t threshold, ProximityMode mode) {
    return (mode == ProximityMode::Exact ? 3 : 4) * threshold + 1;
}

ParticipantState init_participant(
    size_t my_index,
    size_t n_Pi,
    size_t threshold,
    const AvssSessionContext& ctx
) {
    if (my_index >= n_Pi)
        throw std::invalid_argument("Participant error: index is out of range.");
    // Modo FRI (etapa 5): con n >= 4t+1, quien manda Ready por la vía Echo ha
    // visto n - t Echo, de ellos >= n - 2t >= 2t+1 honestos, y GetShare siempre
    // puede decodificar con hasta t valores erróneos (ver reconstruct).
    // Modo exacto (cambio 12): basta n >= 3t+1, como en el paper.
    if (n_Pi < min_participants(threshold, ctx.proximity))
        throw std::invalid_argument(ctx.proximity == ProximityMode::Exact
            ? "Participant error: GetShare needs n >= 3t+1."
            : "Participant error: robust GetShare with the FRI needs n >= 4t+1.");

    // Estado local: puntos públicos, conjunto V de aperturas válidas y
    // marcas para no contar dos veces el Echo o Ready de un mismo emisor.
    ParticipantState state;
    state.my_index = my_index;
    state.n_Pi = n_Pi;
    state.threshold = threshold;
    // Dominio canónico x_i = omega^i (lanza si n no es potencia de 2).
    state.x_coords = make_evaluation_points(n_Pi);
    state.ctx = ctx;

    state.hon_d = false;
    state.V.clear();

    state.seen_echo.assign(n_Pi, false);
    state.pending_echo.assign(n_Pi, std::nullopt);
    state.rdy_counted.assign(n_Pi, false);

    state.ready_count = 0;
    state.ready_sent = false;

    return state;
}

namespace {

bool exact_mode(const ParticipantState& state) {
    return state.ctx.proximity == ProximityMode::Exact;
}

/*
 * Ready por la vía Echo: hon_d = 1 y suficientes Echo válidos. Solo una vez.
 *  - Modo exacto: |V| >= 2t+1 (paper, Fig. 2 l.16). Entonces >= t+1 honestos
 *    con hon_d = 1 mandaron su Echo a todos, y cada honesto acabará teniendo
 *    t+1 valores, todos correctos: bastan para interpolar.
 *  - Modo FRI (etapa 5): |V| >= n - t, para que haya 2t+1 valores correctos
 *    con los que decodificar aunque t sean erróneos.
 */
bool echo_threshold_reached(ParticipantState& state) {
    const size_t needed = exact_mode(state) ? 2 * state.threshold + 1
                                            : state.n_Pi - state.threshold;
    if (!state.ready_sent && state.hon_d && state.V.size() >= needed) {
        state.ready_sent = true;
        return true;
    }
    return false;
}

/*
 * Verifica el Echo que P_j (j lo da el canal) envía a este participante y,
 * si es válido, lo añade a V. Las tres hojas deben estar en la posición de
 * ESTE participante (my_index) dentro de las filas j de phi, r y psi: un Echo
 * con la apertura válida de otra posición se rechaza (cambio 2), y a, b y
 * a + alpha b tienen que estar comprometidos (etapa 4).
 * Devuelve true si con este Echo hay que mandar Ready.
 */
bool verify_and_store_echo(ParticipantState& state, size_t j, const EchoMessage& echo) {
    const FieldElement w_ji = echo.a_ij + state.alpha * echo.b_ij;
    if (!verify_path(state.c_psi_Y[j], hash_element(w_ji),
                     state.my_index, state.n_Pi, echo.path_psi))
        return false;
    if (!verify_path(state.c_r_Y[j], hash_element(echo.b_ij),
                     state.my_index, state.n_Pi, echo.path_r))
        return false;
    if (!verify_path(state.c_phi_Y[j], hash_element(echo.a_ij),
                     state.my_index, state.n_Pi, echo.path_phi))
        return false;

    // Etapa 6: el emisor se marca como visto solo cuando su Echo es válido.
    // Antes se marcaba antes de verificar, y un Echo falso bloqueaba el bueno.
    state.seen_echo[j] = true;
    state.V.push_back(ValidPair{j, echo.a_ij, echo.b_ij});
    return echo_threshold_reached(state);
}

/*
 * Fila privada de P_i: a_i, b_i y a_i + alpha b_i coinciden con sus
 * compromisos y, en modo FRI, a_i, b_i son de grado <= t en Y (etapa 5).
 * Rellena w_row.
 */
bool private_row_ok(
    const ParticipantState& state,
    const BroadcastMessage& broadcast,
    const PrivateMessage& my_share,
    std::vector<FieldElement>& w_row
) {
    const size_t n = state.n_Pi;
    const size_t i = state.my_index;
    if (my_share.a_i.size() != n || my_share.b_i.size() != n)
        return false;

    w_row.assign(n, FieldElement());
    for (size_t j = 0; j < n; ++j)
        w_row[j] = my_share.a_i[j] + state.alpha * my_share.b_i[j];

    if (MerkleTree::commit(my_share.a_i) != broadcast.c_phi_Y[i] ||
        MerkleTree::commit(my_share.b_i) != broadcast.c_r_Y[i] ||
        MerkleTree::commit(w_row) != state.c_psi_Y[i])
        return false;

    // Modo exacto (cambio 12): no hace falta comprobar el grado, como en el
    // paper (Fig. 2 l.7). a_i + alpha b_i es exactamente la fila i de psi, de
    // grado <= t, y a_i, b_i se comprometieron antes de alpha: si alguna no
    // fuera de grado <= t, solo un alpha entre p lo haría posible.
    if (exact_mode(state))
        return true;

    // Modo FRI (etapa 5): el FRI solo dice que psi está CERCA del código. Con
    // esta comprobación, si la fila de un participante honesto fuera incorrecta
    // tendría que diferir de la correcta en >= n - t puntos, y el FRI no lo
    // dejaría pasar. Así, los valores erróneos que lleguen en Echo solo
    // pueden venir de los <= t corruptos, que es lo que la decodificación corrige.
    return rs_is_codeword_on_domain(my_share.a_i, state.threshold) &&
           rs_is_codeword_on_domain(my_share.b_i, state.threshold);
}

} // namespace

DealResponse receive_deal(
    ParticipantState& state,
    const BroadcastMessage& broadcast,
    const PrivateMessage& my_share
) {
    const size_t n = state.n_Pi;
    const size_t t = state.threshold;
    const size_t i = state.my_index;
    DealResponse response;

    // El Deal se procesa una sola vez (un duplicado añadiría otra vez el
    // valor propio a V).
    if (state.deal_received)
        return response;
    state.deal_received = true;

    // Rechaza un mensaje público con tamaños inesperados antes de indexarlo.
    const bool exact = state.ctx.proximity == ProximityMode::Exact;
    if (broadcast.c_phi_Y.size() != n || broadcast.c_r_Y.size() != n)
        return response;
    if (exact ? broadcast.psi.size() != n : broadcast.c_psi_Y.size() != n)
        return response;

    // Rehace el transcript de Fiat–Shamir con SU propio contexto (sesión,
    // Dealer, n, t, p, puntos) y los compromisos difundidos, en el mismo
    // orden que el Dealer. Si el Deal es de otra sesión u otro Dealer, o se
    // ha tocado algún compromiso, los retos (alpha, FRI) salen distintos.
    Transcript tr = start_avss_transcript(state.ctx, n, t, state.x_coords);
    state.alpha = derive_alpha(tr, broadcast.c_phi_Y, broadcast.c_r_Y);

    if (exact) {
        // Modo exacto (cambio 10): psi publicado entero tiene que ser
        // EXACTAMENTE de grado <= t en X y en Y (todas las filas y columnas).
        // Como phi y r se comprometieron antes de alpha, si alguna de las dos
        // no lo fuera, solo un alpha entre p haría que psi lo fuese.
        if (!rs_is_tensor_codeword(broadcast.psi, t))
            return response;
        state.c_psi_Y.resize(n);
        for (size_t j = 0; j < n; ++j)
            state.c_psi_Y[j] = MerkleTree::commit(broadcast.psi[j]);
    } else {
        // FRI bivariado: psi (comprometida fila a fila en c_psi_Y) está cerca
        // de un polinomio de grado <= t en X y en Y. Si falla, se rechaza el
        // Deal entero (paper, Fig. 2 l.3-4).
        absorb_psi_commitments(tr, broadcast.c_psi_Y);
        if (!fri_verify(broadcast.pi, broadcast.c_psi_Y, n, t + 1,
                        avss_fri_query_count(n, t), tr))
            return response;
        state.c_psi_Y = broadcast.c_psi_Y;
    }

    // El Deal público es válido: se guardan los compromisos aunque la fila
    // privada falle. Así un participante al que el Dealer le dio una fila
    // mala sigue pudiendo verificar Echo y obtener su share de los demás.
    state.c_phi_Y = broadcast.c_phi_Y;
    state.c_r_Y = broadcast.c_r_Y;
    state.deal_verified = true;

    std::vector<FieldElement> w_row;
    if (private_row_ok(state, broadcast, my_share, w_row)) {
        state.hon_d = true;

        // V empieza con la subshare diagonal del propio participante.
        state.V.push_back(ValidPair{i, my_share.a_i[i], my_share.b_i[i]});

        // Un Echo por destinatario j != i, con las aperturas de a_ij, b_ij y
        // psi_ij = a_ij + alpha*b_ij en la posición j.
        const MerkleTree::Tree tree_a = MerkleTree::tree_field(my_share.a_i);
        const MerkleTree::Tree tree_b = MerkleTree::tree_field(my_share.b_i);
        const MerkleTree::Tree tree_w = MerkleTree::tree_field(w_row);
        response.echoes.reserve(n - 1);
        for (size_t j = 0; j < n; ++j) {
            if (j == i) continue;
            EchoMessage echo;
            echo.a_ij = my_share.a_i[j];
            echo.b_ij = my_share.b_i[j];
            echo.path_phi = tree_a.path(j);
            echo.path_r = tree_b.path(j);
            echo.path_psi = tree_w.path(j);
            response.echoes.push_back(std::move(echo));
        }
    }

    // Etapa 6: los Echo que llegaron antes que el Deal se verifican ahora.
    for (size_t j = 0; j < n; ++j) {
        if (!state.pending_echo[j]) continue;
        const EchoMessage echo = std::move(*state.pending_echo[j]);
        state.pending_echo[j].reset();
        if (verify_and_store_echo(state, j, echo))
            response.send_ready = true;
    }
    return response;
}

bool receive_echo(
    ParticipantState& state,
    size_t sender,
    const EchoMessage& echo
) {
    // El emisor lo da el canal autenticado, no el mensaje (etapa 6): nadie
    // puede mandar un Echo en nombre de otro. El propio valor ya está en V.
    if (sender >= state.n_Pi || sender == state.my_index || state.seen_echo[sender])
        return false;

    // Etapa 6: en una red asíncrona un Echo puede llegar antes que el Deal.
    // Se guarda (uno por emisor, así el buffer está acotado por n) y se
    // verifica al llegar el Deal. Si el Deal ya llegó y se rechazó, se descarta.
    if (!state.deal_verified) {
        if (!state.deal_received && !state.pending_echo[sender])
            state.pending_echo[sender] = echo;
        return false;
    }
    return verify_and_store_echo(state, sender, echo);
}

bool receive_rdy(
    ParticipantState& state,
    size_t from_index
) {
    // Cuenta a cada emisor una sola vez para que los Ready repetidos no inflen el quórum.
    if (from_index >= state.n_Pi || state.rdy_counted[from_index])
        return false;

    state.rdy_counted[from_index] = true;
    state.ready_count++;

    // El umbral t+1 permite que quien ya vio suficientes Ready retransmita Ready.
    if (!state.ready_sent && state.ready_count >= state.threshold + 1) {
        state.ready_sent = true;
        return true; 
    }
    return false;
}

std::optional<GetShareResult> reconstruct(
    const ParticipantState& state
) {
    const size_t t = state.threshold;
    // GetShare requiere el quórum de Ready del protocolo.
    if (state.ready_count < 2 * t + 1)
        return std::nullopt;

    std::vector<FieldElement> xs, phi_vals, r_vals;
    xs.reserve(state.V.size());
    phi_vals.reserve(state.V.size());
    r_vals.reserve(state.V.size());
    for (const ValidPair& pair : state.V) {
        xs.push_back(state.x_coords[pair.from_index]);
        phi_vals.push_back(pair.a_ji);
        r_vals.push_back(pair.b_ji);
    }

    GetShareResult resultat;  // phi(X, x_i) y r(X, x_i); la share de P_i es phi(0, x_i)

    if (exact_mode(state)) {
        // Cambio 12 (paper, Fig. 2 l.21-22): en modo exacto ningún valor
        // erróneo puede entrar en V (registro, cambio 10), así que basta con
        // interpolar t+1 de ellos.
        if (state.V.size() < t + 1)
            return std::nullopt;
        NTL::vec_ZZ_p px, pa, pb;
        px.SetLength(static_cast<long>(t + 1));
        pa.SetLength(static_cast<long>(t + 1));
        pb.SetLength(static_cast<long>(t + 1));
        for (size_t k = 0; k <= t; ++k) {
            px[static_cast<long>(k)] = xs[k];
            pa[static_cast<long>(k)] = phi_vals[k];
            pb[static_cast<long>(k)] = r_vals[k];
        }
        NTL::interpolate(resultat.phi_share, px, pa);
        NTL::interpolate(resultat.r_share, px, pb);
        return resultat;
    }

    // Modo FRI (etapa 5): se usan TODOS los valores de V, no los t+1 primeros.
    // Cada valor está comprometido por el Dealer (etapa 4), pero el FRI admite
    // que algunos sean erróneos y un corrupto puede reenviar uno de esos. Hay
    // a lo sumo t así (filas de los corruptos; las de los honestos tienen
    // grado t, ver receive_deal). Decodificación en línea: solo se acepta f si
    // coincide con >= 2t+1 valores de V, y por tanto con >= t+1 correctos.
    // Si todavía no se puede, devuelve nullopt: hay que esperar más Echo.
    auto phi_share = rs_online_decode(xs, phi_vals, t, t);
    auto r_share = rs_online_decode(xs, r_vals, t, t);
    if (!phi_share || !r_share)
        return std::nullopt;
    resultat.phi_share = *phi_share;
    resultat.r_share = *r_share;
    return resultat;
}
