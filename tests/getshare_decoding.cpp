// Etapa 5 (modo FRI): GetShare decodifica con todo V (Berlekamp–Welch en
// línea), el umbral de Ready es n - t, y quien recibe una fila mala sigue
// obteniendo su share con los Echo de los demás. El modo exacto usa el
// GetShare del paper (cambio 12, tests/exact_mode.cpp).
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

using Mat = std::vector<std::vector<FieldElement>>;
const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

AvssSessionContext test_ctx() {
    AvssSessionContext ctx;
    ctx.session_id = {'d', 'e', 'c', 'o', 'd', 'e'};
    ctx.dealer_index = 0;
    // La decodificación solo se usa en modo FRI (cambio 12).
    ctx.proximity = ProximityMode::Fri;
    return ctx;
}

Mat grid(const BivPoly& P) {
    const auto x = make_evaluation_points(n);
    Mat M(n, std::vector<FieldElement>(n));
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) M[i][j] = P.evaluate(x[i], x[j]);
    return M;
}

// Columna i de una matriz como polinomio en X (interpolando las n filas).
Uni_Poly column_poly(const Mat& M, std::size_t i) {
    const auto x = make_evaluation_points(n);
    NTL::vec_ZZ_p xs, ys;
    xs.SetLength(n);
    ys.SetLength(n);
    for (std::size_t j = 0; j < n; ++j) { xs[j] = x[j]; ys[j] = M[j][i]; }
    Uni_Poly f;
    NTL::interpolate(f, xs, ys);
    return f;
}

EchoMessage echo_from_rows(std::size_t from, std::size_t to, const Mat& A, const Mat& B, const Mat& W) {
    EchoMessage e;
    e.a_ij = A[from][to];
    e.b_ij = B[from][to];
    e.path_phi = MerkleTree::tree_field(A[from]).path(to);
    e.path_r = MerkleTree::tree_field(B[from]).path(to);
    e.path_psi = MerkleTree::tree_field(W[from]).path(to);
    return e;
}

void give_ready_quorum(ParticipantState& P) {
    for (std::size_t s = 0; s <= 2 * t; ++s) receive_rdy(P, s);
}

/*
 * Dealer malicioso aliado con P_1, P_2, P_3: en la fila de A de cada uno
 * cambia UN valor, el de la columna de P_10. Todo está comprometido antes de
 * alpha (etapa 4), así que esos Echo pasan las tres rutas Merkle. El FRI solo
 * garantiza que psi está cerca del código: unos pocos errores pueden pasar
 * con probabilidad no despreciable (y el Dealer puede reintentar el Fiat–
 * Shamir). Aquí se supone que el FRI ya aceptó y se prueba lo que pasa después.
 */
void test_corrupt_rows_are_decoded() {
    const BivPoly phi = rand_biv_poly(t, random_element());
    const BivPoly r = rand_biv_poly(t);
    const Mat A_true = grid(phi), B = grid(r);
    const std::size_t victim = 9;  // P_10

    Mat A = A_true;
    for (std::size_t j = 0; j < t; ++j) {
        FieldElement junk;
        do junk = random_element(); while (NTL::IsZero(junk));
        A[j][victim] += junk;
    }

    const auto x = make_evaluation_points(n);
    std::vector<Commitment> c_phi_Y(n), c_r_Y(n), c_psi_Y(n);
    for (std::size_t i = 0; i < n; ++i) {
        c_phi_Y[i] = MerkleTree::commit(A[i]);
        c_r_Y[i] = MerkleTree::commit(B[i]);
    }
    Transcript tr = start_avss_transcript(test_ctx(), n, t, x);
    const FieldElement alpha = derive_alpha(tr, c_phi_Y, c_r_Y);
    Mat W(n, std::vector<FieldElement>(n));
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j) W[i][j] = A[i][j] + alpha * B[i][j];
        c_psi_Y[i] = MerkleTree::commit(W[i]);
    }

    // Estado de P_10 tras aceptar el Deal (su propia fila es correcta).
    ParticipantState P = init_participant(victim, n, t, test_ctx());
    P.alpha = alpha;
    P.c_phi_Y = c_phi_Y;
    P.c_r_Y = c_r_Y;
    P.c_psi_Y = c_psi_Y;
    P.deal_received = true;
    P.deal_verified = true;
    P.hon_d = true;
    P.V.push_back(ValidPair{victim, A[victim][victim], B[victim][victim]});
    give_ready_quorum(P);

    // Llegan primero los Echo de los corruptos.
    bool all_accepted = true;
    for (std::size_t j = 0; j < t; ++j) {
        const std::size_t before = P.V.size();
        receive_echo(P, j, echo_from_rows(j, victim, A, B, W));
        all_accepted = all_accepted && P.V.size() == before + 1;
    }
    check(all_accepted, "los 3 Echo con valor erróneo pasan las rutas Merkle (están comprometidos)");

    // Control: lo que hacía GetShare antes (interpolar los t+1 primeros de V).
    {
        NTL::vec_ZZ_p xs, ys;
        xs.SetLength(t + 1);
        ys.SetLength(t + 1);
        for (std::size_t k = 0; k <= t; ++k) { xs[k] = x[P.V[k].from_index]; ys[k] = P.V[k].a_ji; }
        Uni_Poly old;
        NTL::interpolate(old, xs, ys);
        check(old != column_poly(A_true, victim),
              "control: interpolar los t+1 primeros valores de V da una share INCORRECTA");
    }
    check(!reconstruct(P), "con 1 propio + 3 erróneos, reconstruct espera (nullopt)");

    // Ahora llegan los honestos, uno a uno.
    std::size_t decoded_at = 0;
    bool always_right = true;
    for (std::size_t j = t; j < n; ++j) {
        if (j == victim) continue;
        receive_echo(P, j, echo_from_rows(j, victim, A, B, W));
        auto res = reconstruct(P);
        if (res && decoded_at == 0) decoded_at = P.V.size();
        if (res) always_right = always_right && res->phi_share == column_poly(A_true, victim) &&
                                res->r_share == column_poly(B, victim);
    }
    check(decoded_at == 3 * t + 1,
          "decodifica en cuanto hay 2t+1 = 7 valores correctos (|V| = 10)");
    check(always_right, "la share decodificada es siempre phi(X, x_10) y r(X, x_10) correctos");
}

// Con un Dealer honesto, Ready por la vía Echo sale exactamente con |V| = n - t.
void test_ready_threshold() {
    const DealResult deal = run_deal(random_element(), n, t, test_ctx());
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    for (std::size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, t, test_ctx()));
        E[i] = receive_deal(P[i], deal.broadcast_data, deal.private_data[i]).echoes;
    }
    const std::size_t victim = 4;
    std::size_t ready_at = 0;
    for (std::size_t s = 0; s < n; ++s) {
        if (s == victim) continue;
        if (receive_echo(P[victim], s, E[s][victim < s ? victim : victim - 1])) ready_at = P[victim].V.size();
    }
    check(ready_at == n - t, "Ready por la vía Echo al llegar a |V| = n - t = 13 (antes: 2t+1 = 7)");
}

// P_5 recibe una fila que no es la suya: hon_d = false y no manda Echo,
// pero conserva los compromisos y obtiene su share con los Echo de los demás.
void test_bad_private_row_still_gets_share() {
    const DealResult deal = run_deal(random_element(), n, t, test_ctx());
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    const std::size_t victim = 4;
    for (std::size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, t, test_ctx()));
        const PrivateMessage& row = deal.private_data[i == victim ? 3 : i];
        E[i] = receive_deal(P[i], deal.broadcast_data, row).echoes;
    }
    check(!P[victim].hon_d && E[victim].empty(), "P_5 con la fila de P_4: hon_d = false, no manda Echo");
    check(P[victim].c_phi_Y.size() == n, "P_5 conserva los compromisos públicos (el FRI pasó)");

    for (std::size_t s = 0; s < n; ++s) {
        if (s == victim) continue;
        receive_echo(P[victim], s, E[s][victim < s ? victim : victim - 1]);
    }
    give_ready_quorum(P[victim]);
    auto res = reconstruct(P[victim]);

    Mat A(n);
    for (std::size_t j = 0; j < n; ++j) A[j] = deal.private_data[j].a_i;
    check(res && res->phi_share == column_poly(A, victim), "P_5 obtiene su share correcta con los Echo de los demás");
}

void test_parameters() {
    bool threw = false;
    try { init_participant(0, 12, 3, test_ctx()); } catch (const std::invalid_argument&) { threw = true; }
    check(threw, "init_participant rechaza n = 12 < 4t+1 = 13");
}

} // namespace

int main() {
    init_field(system_prime());
    test_corrupt_rows_are_decoded();
    test_ready_threshold();
    test_bad_private_row_still_gets_share();
    test_parameters();
    std::cout << (failures == 0 ? "\nAll GetShare decoding checks passed.\n"
                                : "\nSome GetShare decoding checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}
