// Etapa 4: el valor a_{j,i} de un Echo queda ligado a la fila j de phi
// comprometida (c_phi_Y[j]), fijada antes de alpha. Regresión de la PoC 4.
#include <iostream>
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
    ctx.session_id = {'e', 'c', 'h', 'o'};
    ctx.dealer_index = 0;
    // Este test construye a mano Deals con FRI (la PoC 4 en modo FRI); el modo
    // exacto se prueba en exact_mode.cpp.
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

// Deal que publicaría un Dealer con filas A, B comprometidas y una psi W
// arbitraria (compromisos, alpha, FRI), exactamente como run_deal.
struct Forged {
    BroadcastMessage bc;
    FieldElement alpha;
    Mat W;
};

Forged forge(const Mat& A, const Mat& B, const BivPoly& phi, const BivPoly& r_true) {
    const auto x = make_evaluation_points(n);
    Forged d;
    d.bc.c_phi_Y.resize(n);
    d.bc.c_r_Y.resize(n);
    for (std::size_t i = 0; i < n; ++i) {
        d.bc.c_phi_Y[i] = MerkleTree::commit(A[i]);
        d.bc.c_r_Y[i] = MerkleTree::commit(B[i]);
    }
    Transcript tr = start_avss_transcript(test_ctx(), n, t, x);
    d.alpha = derive_alpha(tr, d.bc.c_phi_Y, d.bc.c_r_Y);
    // psi EXACTO = phi + alpha r_true (pasa el FRI), aunque B no sea r_true.
    d.W.assign(n, std::vector<FieldElement>(n));
    std::vector<MerkleTree::Tree> rows(n);
    d.bc.c_psi_Y.resize(n);
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j)
            d.W[i][j] = phi.evaluate(x[i], x[j]) + d.alpha * r_true.evaluate(x[i], x[j]);
        rows[i] = MerkleTree::tree_field(d.W[i]);
        d.bc.c_psi_Y[i] = rows[i].root();
    }
    absorb_psi_commitments(tr, d.bc.c_psi_Y);
    d.bc.pi = fri_prove(d.W, rows, t + 1, avss_fri_query_count(n, t), tr);
    return d;
}

EchoMessage echo_from_rows(std::size_t to, const FieldElement& a,
                           const std::vector<FieldElement>& a_row,
                           const std::vector<FieldElement>& b_row,
                           const std::vector<FieldElement>& w_row,
                           const FieldElement& b) {
    EchoMessage e;
    e.a_ij = a;
    e.b_ij = b;
    e.path_phi = MerkleTree::tree_field(a_row).path(to);
    e.path_r = MerkleTree::tree_field(b_row).path(to);
    e.path_psi = MerkleTree::tree_field(w_row).path(to);
    return e;
}

bool echo_accepted(const ParticipantState& before_state, std::size_t sender, const EchoMessage& e) {
    ParticipantState s = before_state;
    const std::size_t v = s.V.size();
    receive_echo(s, sender, e);
    return s.V.size() == v + 1;
}

void test_honest() {
    const DealResult deal = run_deal(random_element(), n, t, test_ctx());
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    for (std::size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, t, test_ctx()));
        E[i] = receive_deal(P[i], deal.broadcast_data, deal.private_data[i]).echoes;
    }
    const std::size_t victim = 9;
    for (std::size_t s = 0; s < n; ++s) {
        if (s == victim) continue;
        receive_echo(P[victim], s, E[s][victim < s ? victim : victim - 1]);
    }
    check(P[victim].V.size() == n, "con Dealer honesto, P_10 acepta los n-1 Echo (|V| = n)");

    // Echo honesto de P_2 con a alterado (b y rutas intactas): se rechaza.
    ParticipantState fresh = init_participant(victim, n, t, test_ctx());
    receive_deal(fresh, deal.broadcast_data, deal.private_data[victim]);
    EchoMessage bad = E[1][victim - 1];
    FieldElement one;
    NTL::conv(one, 1L);
    bad.a_ij += one;
    check(!echo_accepted(fresh, 1, bad), "Echo con a alterado se rechaza");

    EchoMessage wrong_pos = E[1][victim - 1];
    wrong_pos.path_phi = E[1][4].path_phi;  // ruta de a para otra posición
    check(!echo_accepted(fresh, 1, wrong_pos), "Echo con la ruta de a de otra posición se rechaza");

    EchoMessage no_path = E[1][victim - 1];
    no_path.path_phi.siblings.clear();
    check(!echo_accepted(fresh, 1, no_path), "Echo sin ruta de a se rechaza");
}

void test_poc4() {
    const BivPoly phi = rand_biv_poly(t, random_element());
    const BivPoly r = rand_biv_poly(t);
    const Mat A = grid(phi);
    Mat B = grid(r);
    for (std::size_t j = 0; j < n; ++j) B[0][j] = random_element();  // fila de r de P_1: basura
    const Forged d = forge(A, B, phi, r);

    const std::size_t victim = 9;  // P_10, honesta
    ParticipantState P = init_participant(victim, n, t, test_ctx());
    receive_deal(P, d.bc, PrivateMessage{A[victim], B[victim]});
    check(P.hon_d, "PoC 4: P_10 acepta el Deal (psi es exacto y pasa el FRI)");

    // Opción 1 del atacante: a falso = psi - alpha*b (lo que funcionaba antes).
    const FieldElement a_fake = d.W[0][victim] - d.alpha * B[0][victim];
    check(a_fake != A[0][victim], "PoC 4: el a falso no es phi(x_1, x_10)");
    check(!echo_accepted(P, 0, echo_from_rows(victim, a_fake, A[0], B[0], d.W[0], B[0][victim])),
          "PoC 4: el Echo con a falso se rechaza (no está en c_phi_Y[0])");

    // Opción 2: a verdadero (pasa la ruta de phi), pero entonces a + alpha*b != psi.
    check(!echo_accepted(P, 0, echo_from_rows(victim, A[0][victim], A[0], B[0], d.W[0], B[0][victim])),
          "PoC 4: el Echo con a verdadero y b basura se rechaza (a + alpha b no es psi)");

    // Un Echo honesto de otra fila sí entra.
    check(echo_accepted(P, 1, echo_from_rows(victim, A[1][victim], A[1], B[1], d.W[1], B[1][victim])),
          "PoC 4: el Echo honesto de P_2 se acepta");
}

} // namespace

int main() {
    init_field(system_prime());
    test_honest();
    test_poc4();
    std::cout << (failures == 0 ? "\nAll Echo binding checks passed.\n"
                                : "\nSome Echo binding checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}
