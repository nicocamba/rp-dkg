// Cambio 10: modo exacto de la prueba de proximidad. El Dealer publica psi
// entero y cada participante comprueba que TODAS sus filas y columnas son de
// grado <= t. A diferencia del FRI, la garantía es exacta: ni un solo valor
// erróneo comprometido puede pasar.
// Cambio 12: por eso GetShare usa en este modo el algoritmo del paper:
// Ready con 2t+1 Echo, interpolar t+1 valores y n >= 3t+1.
#include <functional>
#include <iostream>
#include <string>
#include <vector>

#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/reed_solomon.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

using Mat = std::vector<std::vector<FieldElement>>;
const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

AvssSessionContext exact_ctx(ProximityMode mode = ProximityMode::Exact) {
    AvssSessionContext ctx;
    ctx.session_id = {'e', 'x', 'a', 'c', 't'};
    ctx.dealer_index = 0;
    ctx.proximity = mode;
    return ctx;
}

FieldElement nonzero() {
    FieldElement e;
    do e = random_element(); while (NTL::IsZero(e));
    return e;
}

Mat grid(const BivPoly& P) {
    const auto x = make_evaluation_points(n);
    Mat M(n, std::vector<FieldElement>(n));
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) M[i][j] = P.evaluate(x[i], x[j]);
    return M;
}

// Deal en modo exacto a partir de A, B comprometidas; psi = make_psi(alpha).
struct Forged {
    BroadcastMessage bc;
    FieldElement alpha;
};

Forged forge(const Mat& A, const Mat& B, const std::function<Mat(const FieldElement&)>& make_psi) {
    Forged d;
    d.bc.c_phi_Y.resize(n);
    d.bc.c_r_Y.resize(n);
    for (std::size_t i = 0; i < n; ++i) {
        d.bc.c_phi_Y[i] = MerkleTree::commit(A[i]);
        d.bc.c_r_Y[i] = MerkleTree::commit(B[i]);
    }
    Transcript tr = start_avss_transcript(exact_ctx(), n, t, make_evaluation_points(n));
    d.alpha = derive_alpha(tr, d.bc.c_phi_Y, d.bc.c_r_Y);
    d.bc.psi = make_psi(d.alpha);
    return d;
}

Mat combine(const Mat& A, const Mat& B, const FieldElement& alpha) {
    Mat W(n, std::vector<FieldElement>(n));
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) W[i][j] = A[i][j] + alpha * B[i][j];
    return W;
}

EchoMessage echo_from_rows(std::size_t to, const FieldElement& a, const FieldElement& b,
                           const std::vector<FieldElement>& a_row,
                           const std::vector<FieldElement>& b_row,
                           const std::vector<FieldElement>& w_row) {
    EchoMessage e;
    e.a_ij = a;
    e.b_ij = b;
    e.path_phi = MerkleTree::tree_field(a_row).path(to);
    e.path_r = MerkleTree::tree_field(b_row).path(to);
    e.path_psi = MerkleTree::tree_field(w_row).path(to);
    return e;
}

bool echo_accepted(ParticipantState P, std::size_t sender, const EchoMessage& e) {
    const std::size_t v = P.V.size();
    receive_echo(P, sender, e);
    return P.V.size() == v + 1;
}

void test_default_mode() {
    check(default_proximity_mode(16) == ProximityMode::Exact, "n = 16: modo exacto por defecto");
    check(default_proximity_mode(256) == ProximityMode::Exact, "n = 256: modo exacto por defecto");
    check(default_proximity_mode(FRI_MIN_PARTICIPANTS) == ProximityMode::Fri, "n = 512: FRI por defecto");
}

void test_honest() {
    const DealResult deal = run_deal(random_element(), n, t, exact_ctx());
    check(deal.broadcast_data.psi.size() == n && deal.broadcast_data.c_psi_Y.empty() &&
              deal.broadcast_data.pi.layer0.empty(),
          "el Deal exacto publica psi entero (n x n) y ninguna prueba FRI");
    bool all = true;
    for (std::size_t i = 0; i < n; ++i) {
        ParticipantState p = init_participant(i, n, t, exact_ctx());
        all = all && receive_deal(p, deal.broadcast_data, deal.private_data[i]).echoes.size() == n - 1 && p.hon_d;
    }
    check(all, "Deal honesto: las n parties lo aceptan");
}

// Lo que el FRI no garantiza: UN solo valor erróneo en A (y por tanto en psi).
void test_single_error_rejected() {
    const Mat A_true = grid(rand_biv_poly(t, random_element()));
    const Mat B = grid(rand_biv_poly(t));
    Mat A = A_true;
    A[5][9] += nonzero();
    const Forged d = forge(A, B, [&](const FieldElement& alpha) { return combine(A, B, alpha); });
    bool none = true;
    for (std::size_t i = 0; i < n; ++i) {
        ParticipantState p = init_participant(i, n, t, exact_ctx());
        receive_deal(p, d.bc, PrivateMessage{A[i], B[i]});
        none = none && !p.deal_verified;
    }
    check(none, "un solo valor erróneo de 256 en psi: TODOS rechazan el Deal (con el FRI pasaría con prob. ~2^-24)");
}

// El Dealer publica psi exacto pero A tiene un error en la fila de un
// corrupto (P_1): el Echo de P_1 con ese valor no cuadra con psi y se rechaza.
// En modo exacto ningún valor erróneo puede entrar en V.
void test_error_cannot_enter_V() {
    const BivPoly phi = rand_biv_poly(t, random_element());
    const BivPoly r = rand_biv_poly(t);
    const Mat A_true = grid(phi), B = grid(r);
    Mat A = A_true;
    const std::size_t victim = 9;
    A[0][victim] += nonzero();
    const Forged d = forge(A, B, [&](const FieldElement& alpha) { return combine(A_true, B, alpha); });

    ParticipantState P = init_participant(victim, n, t, exact_ctx());
    receive_deal(P, d.bc, PrivateMessage{A[victim], B[victim]});
    check(P.hon_d, "psi exacto: P_10 acepta el Deal");
    const auto W = combine(A_true, B, d.alpha);
    check(!echo_accepted(P, 0, echo_from_rows(victim, A[0][victim], B[0][victim], A[0], B[0], W[0])),
          "el Echo de P_1 con el valor erróneo comprometido se rechaza (a + alpha b != psi publicado)");

    ParticipantState P1 = init_participant(0, n, t, exact_ctx());
    receive_deal(P1, d.bc, PrivateMessage{A[0], B[0]});
    check(P1.deal_verified && !P1.hon_d, "y la propia P_1, si fuera honesta, rechazaría su fila");
}

// PoC 3 en modo exacto: basura en una columna de todas las filas.
void test_poc3() {
    Mat A = grid(rand_biv_poly(t, random_element()));
    const Mat B = grid(rand_biv_poly(t));
    const FieldElement junk = random_element();
    for (std::size_t i = 0; i < n; ++i) A[i][t + 1] += junk;
    const Forged d = forge(A, B, [&](const FieldElement& alpha) { return combine(A, B, alpha); });
    ParticipantState P = init_participant(9, n, t, exact_ctx());
    receive_deal(P, d.bc, PrivateMessage{A[9], B[9]});
    check(!P.deal_verified, "PoC 3 en modo exacto: columna basura, el Deal se rechaza");
}

// PoC 4 en modo exacto: fila de r basura para P_1 y psi exacto.
void test_poc4() {
    const BivPoly phi = rand_biv_poly(t, random_element());
    const BivPoly r = rand_biv_poly(t);
    const Mat A = grid(phi), B_true = grid(r);
    Mat B = B_true;
    for (std::size_t j = 0; j < n; ++j) B[0][j] = random_element();
    const Forged d = forge(A, B, [&](const FieldElement& alpha) { return combine(A, B_true, alpha); });
    const std::size_t victim = 9;
    ParticipantState P = init_participant(victim, n, t, exact_ctx());
    receive_deal(P, d.bc, PrivateMessage{A[victim], B[victim]});
    const auto W = combine(A, B_true, d.alpha);
    const FieldElement a_fake = W[0][victim] - d.alpha * B[0][victim];
    check(P.hon_d &&
              !echo_accepted(P, 0, echo_from_rows(victim, a_fake, B[0][victim], A[0], B[0], W[0])) &&
              !echo_accepted(P, 0, echo_from_rows(victim, A[0][victim], B[0][victim], A[0], B[0], W[0])),
          "PoC 4 en modo exacto: se rechazan las dos variantes del Echo de P_1");
}

// Cambio 12: umbrales del paper en modo exacto.
void test_paper_thresholds() {
    check(min_participants(t, ProximityMode::Exact) == 3 * t + 1 &&
              min_participants(t, ProximityMode::Fri) == 4 * t + 1,
          "n mínimo: 3t+1 en modo exacto (paper), 4t+1 en modo FRI");
    bool exact_t5 = true, exact_t6 = false, fri_t4 = false;
    try { init_participant(0, 16, 5, exact_ctx()); } catch (const std::invalid_argument&) { exact_t5 = false; }
    try { init_participant(0, 16, 6, exact_ctx()); } catch (const std::invalid_argument&) { exact_t6 = true; }
    try { init_participant(0, 16, 4, exact_ctx(ProximityMode::Fri)); } catch (const std::invalid_argument&) { fri_t4 = true; }
    check(exact_t5 && exact_t6 && fri_t4,
          "n = 16: modo exacto admite t = 5 y rechaza t = 6; el FRI rechaza t = 4");

    // Ready por la vía Echo: con 2t+1 = 7 Echo válidos (antes n - t = 13).
    const DealResult deal = run_deal(random_element(), n, t, exact_ctx());
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    for (std::size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, t, exact_ctx()));
        E[i] = receive_deal(P[i], deal.broadcast_data, deal.private_data[i]).echoes;
    }
    const std::size_t victim = 9;
    std::size_t ready_at = 0;
    for (std::size_t s = 0; s < n && ready_at == 0; ++s) {
        if (s == victim) continue;
        if (receive_echo(P[victim], s, E[s][victim < s ? victim : victim - 1]))
            ready_at = P[victim].V.size();
    }
    check(ready_at == 2 * t + 1, "modo exacto: Ready por la vía Echo al llegar a |V| = 2t+1 = 7 (paper)");
}

// Cambio 12: en modo exacto GetShare interpola t+1 valores; en modo FRI no
// basta, porque necesita 2t+1 valores que coincidan.
void test_reconstruct_with_t_plus_1() {
    const std::size_t victim = 9;
    bool exact_ok = false, fri_waits = false;
    for (ProximityMode mode : {ProximityMode::Exact, ProximityMode::Fri}) {
        const DealResult deal = run_deal(random_element(), n, t, exact_ctx(mode));
        ParticipantState P = init_participant(victim, n, t, exact_ctx(mode));
        receive_deal(P, deal.broadcast_data, deal.private_data[victim]);
        std::vector<ParticipantState> others;
        for (std::size_t s = 0; P.V.size() < t + 1; ++s) {
            if (s == victim) continue;
            ParticipantState Q = init_participant(s, n, t, exact_ctx(mode));
            const auto echoes = receive_deal(Q, deal.broadcast_data, deal.private_data[s]).echoes;
            receive_echo(P, s, echoes[victim < s ? victim : victim - 1]);
        }
        for (std::size_t s = 0; s <= 2 * t; ++s) receive_rdy(P, s);
        const auto res = reconstruct(P);

        // Columna correcta phi(X, x_victim): los n valores A[j][victim].
        std::vector<FieldElement> col(n);
        for (std::size_t j = 0; j < n; ++j) col[j] = deal.private_data[j].a_i[victim];
        if (mode == ProximityMode::Exact)
            exact_ok = res && rs_agreement(res->phi_share, make_evaluation_points(n), col) == n;
        else
            fri_waits = !res;
    }
    check(exact_ok, "modo exacto: con |V| = t+1 = 4 y 2t+1 Ready, interpola la columna correcta");
    check(fri_waits, "modo FRI: con |V| = t+1 todavía espera (decodificar necesita 2t+1 valores)");
}

// Cambio 12: AVSS completo con n = 16, t = 5 (n = 3t+1, el máximo del paper),
// con los 5 corruptos sin mandar Echo ni Ready.
void test_t5_end_to_end() {
    const std::size_t T = 5;
    const FieldElement secret = random_element();
    const DealResult deal = run_deal(secret, n, T, exact_ctx());
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    for (std::size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, T, exact_ctx()));
        E[i] = receive_deal(P[i], deal.broadcast_data, deal.private_data[i]).echoes;
    }
    std::vector<bool> ready(n, false);
    for (std::size_t s = T; s < n; ++s)  // P_1..P_5 corruptos: callados
        for (std::size_t r = 0; r < n; ++r)
            if (r != s && receive_echo(P[r], s, E[s][r < s ? r : r - 1])) ready[r] = true;
    for (std::size_t s = T; s < n; ++s)
        if (ready[s])
            for (std::size_t r = 0; r < n; ++r) receive_rdy(P[r], s);

    const auto xs = make_evaluation_points(n);
    std::vector<FieldElement> shares;
    bool all = true;
    for (std::size_t i = 0; i < n; ++i) {
        const auto res = reconstruct(P[i]);
        all = all && res.has_value();
        if (res) shares.push_back(NTL::eval(res->phi_share, FieldElement(0)));
    }
    check(all && rs_is_codeword(xs, shares, T) && interpolate_at_zero(xs, shares, T + 1) == secret,
          "n = 16, t = 5 con 5 corruptos callados: los 16 obtienen shares de un mismo polinomio de grado 5 que da el secreto");
}

} // namespace

int main() {
    init_field(system_prime());
    test_default_mode();
    test_honest();
    test_single_error_rejected();
    test_error_cannot_enter_V();
    test_poc3();
    test_poc4();
    test_paper_thresholds();
    test_reconstruct_with_t_plus_1();
    test_t5_end_to_end();
    std::cout << (failures == 0 ? "\nAll exact-mode checks passed.\n"
                                : "\nSome exact-mode checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}
