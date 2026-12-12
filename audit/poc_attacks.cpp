// Pruebas de concepto de la auditoría. No modifican el proyecto: usan
// libavss_core tal cual. Cada ataque imprime "ATAQUE OK" si el fallo existe.
// Desde la etapa 6 está registrado en CMake como test (test_poc_attacks):
// devuelve 1 si algún ataque vuelve a funcionar.
#include <iostream>
#include <NTL/mat_ZZ_p.h>
#include <NTL/vec_ZZ_p.h>
#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

static const size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;

static AvssSessionContext poc_ctx() {
    AvssSessionContext ctx;
    ctx.session_id = {'p', 'o', 'c'};
    ctx.dealer_index = 0;
    // Las PoC 3 y 4 construyen a mano Deals con FRI: se prueban en modo FRI.
    // El modo exacto (cambio 10) tiene sus propios tests en tests/exact_mode.cpp.
    ctx.proximity = ProximityMode::Fri;
    return ctx;
}

// Un control que falla invalida el "sin efecto" de su PoC.
static int control_failures = 0;

static std::vector<FieldElement> points() { return make_evaluation_points(n); }

// ---------------------------------------------------------------------------
// 1) Privacidad. Dos parties corruptas (P_1, P_2) conocen su fila phi(x_i,Y)
//    (mensaje privado del Dealer) y su columna phi(x_k,x_i) (Echo de los
//    honestos) e intentan resolver el sistema lineal para obtener phi(0,0).
//    Antes del arreglo, phi tenía grado TOTAL <= t (10 incógnitas) y el
//    sistema quedaba determinado. Ahora phi está en F_t[X,Y] (16 incógnitas
//    para t=3): el sistema tiene rango < 16 y phi(0,0) queda libre.
// ---------------------------------------------------------------------------
static bool attack_privacy() {
    auto x = points();
    FieldElement secret = random_element();
    DealResult d = run_deal(secret, n, t, poc_ctx());

    // Incógnitas: coeficientes c_{a,b} de X^a Y^b con a,b <= t (modelo F_t[X,Y]).
    std::vector<std::pair<long, long>> mon;
    for (long a = 0; a <= (long)t; ++a)
        for (long b = 0; b <= (long)t; ++b) mon.push_back({a, b});

    std::vector<std::vector<FieldElement>> rows;
    std::vector<FieldElement> rhs;
    auto add_eq = [&](const FieldElement& X, const FieldElement& Y, const FieldElement& v) {
        std::vector<FieldElement> r;
        for (auto [a, b] : mon) r.push_back(NTL::power(X, a) * NTL::power(Y, b));
        rows.push_back(r); rhs.push_back(v);
    };
    for (size_t c = 0; c < t; ++c) {                 // P_1..P_t corruptas (máximo permitido)
        for (size_t j = 0; j < n; ++j)               // su fila privada a_c[j] = phi(x_c,x_j)
            add_eq(x[c], x[j], d.private_data[c].a_i[j]);
        for (size_t k = t; k < n; ++k)               // Echo de P_k honesta: a_k[c] = phi(x_k,x_c)
            add_eq(x[k], x[c], d.private_data[k].a_i[c]);
    }
    // Mínimos cuadrados no hace falta: elegimos |mon| ecuaciones independientes
    // con eliminación gaussiana sobre el sistema completo (A^T A en F_p no sirve).
    long m = (long)rows.size(), u = (long)mon.size();
    NTL::mat_ZZ_p M; M.SetDims(m, u + 1);
    for (long i = 0; i < m; ++i) {
        for (long j = 0; j < u; ++j) M[i][j] = rows[i][j];
        M[i][u] = rhs[i];
    }
    long rank = NTL::gauss(M);  // forma escalonada
    std::cout << "   [PoC 1] " << t << " parties corruptas: " << m << " ecuaciones, "
              << u << " incognitas, rango " << rank << "\n";
    if (rank < u) return false;  // phi no queda determinada: el secreto sigue oculto
    // Sustitución hacia atrás: la incógnita 0 es c_{0,0} = phi(0,0).
    NTL::vec_ZZ_p sol; sol.SetLength(u);
    for (long i = u - 1; i >= 0; --i) {
        FieldElement acc = M[i][u];
        for (long j = i + 1; j < u; ++j) acc -= M[i][j] * sol[j];
        sol[i] = acc / M[i][i];
    }
    return sol[0] == secret;
}

// ---------------------------------------------------------------------------
// 2) Echo con la posición cambiada: un P_1 bizantino envía a P_10 la apertura
//    VÁLIDA de su posición 5 (a_{1,5}, b_{1,5} y sus rutas) en vez de la
//    posición 10. verify_path no comprueba el índice de la hoja, así que
//    P_10 la acepta como phi(x_1,x_10) y su share queda mal.
// ---------------------------------------------------------------------------
static bool attack_echo_position_swap() {
    auto x = points();
    DealResult d = run_deal(random_element(), n, t, poc_ctx());
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    for (size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, t, poc_ctx()));
        E[i] = receive_deal(P[i], d.broadcast_data, d.private_data[i]).echoes;
    }
    const size_t victim = 9;
    // E[s] está indexado por receptor saltando s: posición del receptor r es r-1 si r>s.
    auto echo_to = [&](size_t s, size_t r) { return E[s][r < s ? r : r - 1]; };

    // P_1 (s=0) es el primero que llega a la víctima, para que entre en V[1].
    EchoMessage evil = echo_to(0, 4);   // apertura válida pensada para P_5
    receive_echo(P[victim], 0, evil);  // por el canal de P_1
    for (size_t s = 1; s < n; ++s)
        if (s != victim) receive_echo(P[victim], s, echo_to(s, victim));
    for (size_t s = 0; s < n; ++s) receive_rdy(P[victim], s);

    auto res = reconstruct(P[victim]);
    if (!res) return false;
    FieldElement got, zero; NTL::conv(zero, 0L);
    NTL::eval(got, res->phi_share, zero);
    // Share correcta: interpolar la columna honesta phi(x_k, x_victim).
    NTL::vec_ZZ_p xs, ys; xs.SetLength(t + 1); ys.SetLength(t + 1);
    for (size_t k = 0; k <= t; ++k) { xs[k] = x[k]; ys[k] = d.private_data[k].a_i[victim]; }
    Uni_Poly col; NTL::interpolate(col, xs, ys);
    FieldElement expected; NTL::eval(expected, col, zero);
    return got != expected;  // aceptó el Echo y obtuvo una share incorrecta
}

using Mat = std::vector<std::vector<FieldElement>>;

// Lo que publicaría un Dealer (malicioso o no) a partir de sus matrices A y B,
// siguiendo exactamente run_deal: compromisos, alpha, W = A + alpha B, FRI.
struct ForgedDeal {
    BroadcastMessage bc;
    std::vector<MerkleTree::Tree> rows;  // árboles de las filas de W
    FieldElement alpha;
    Mat W;
};

static ForgedDeal forge_deal(const Mat& A, const Mat& B,
                             const BivPoly* phi = nullptr, const BivPoly* r_true = nullptr) {
    auto x = points();
    ForgedDeal d;
    d.bc.c_r_Y.resize(n);
    std::vector<Commitment> c_a(n);
    for (size_t i = 0; i < n; ++i) { d.bc.c_r_Y[i] = MerkleTree::commit(B[i]); c_a[i] = MerkleTree::commit(A[i]); }
    d.bc.c_phi_Y = c_a;
    Transcript tr = start_avss_transcript(poc_ctx(), n, t, x);
    d.alpha = derive_alpha(tr, d.bc.c_phi_Y, d.bc.c_r_Y);
    d.W.assign(n, std::vector<FieldElement>(n));
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < n; ++j)
            // Por defecto W = A + alpha B. Si se dan phi y r_true, W = (phi + alpha r_true)
            // evaluado: un psi EXACTO aunque B (comprometida) no sea r_true.
            d.W[i][j] = (phi && r_true) ? phi->evaluate(x[i], x[j]) + d.alpha * r_true->evaluate(x[i], x[j])
                                        : A[i][j] + d.alpha * B[i][j];
    d.rows.resize(n);
    d.bc.c_psi_Y.resize(n);
    for (size_t i = 0; i < n; ++i) { d.rows[i] = MerkleTree::tree_field(d.W[i]); d.bc.c_psi_Y[i] = d.rows[i].root(); }
    absorb_psi_commitments(tr, d.bc.c_psi_Y);
    d.bc.pi = fri_prove(d.W, d.rows, t + 1, avss_fri_query_count(n, t), tr);
    return d;
}

static void evaluate_grid(const BivPoly& P, Mat& M) {
    auto x = points();
    M.assign(n, std::vector<FieldElement>(n));
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < n; ++j) M[i][j] = P.evaluate(x[i], x[j]);
}

// ---------------------------------------------------------------------------
// 3) Prueba de proximidad. Un Dealer malicioso mete basura en la columna t+1
//    de TODAS las filas de A (y por tanto de psi), con todos sus compromisos
//    coherentes, y ejecuta el prover del FRI sobre esa psi. Con la prueba de
//    Lyna (verify_prox, solo columnas 0..t) P_10 aceptaba una fila que no es
//    de grado t. Con el FRI bivariado (etapa 3) debe rechazar el Deal.
// ---------------------------------------------------------------------------
static bool attack_proximity_proof() {
    auto x = points();
    Mat A, B;
    evaluate_grid(rand_biv_poly(t, random_element()), A);
    evaluate_grid(rand_biv_poly(t), B);
    const size_t victim = 9;   // P_10, honesta

    // Control: el mismo Deal construido a mano SIN basura debe aceptarse;
    // si no, la PoC estaría mal construida y su "sin efecto" no diría nada.
    {
        const ForgedDeal ok = forge_deal(A, B);
        PrivateMessage m{A[victim], B[victim]};
        ParticipantState Q = init_participant(victim, n, t, poc_ctx());
        receive_deal(Q, ok.bc, m);
        if (!Q.deal_verified || !Q.hon_d) ++control_failures;
        if (!Q.deal_verified || !Q.hon_d) std::cout << "  [PoC 3] CONTROL FALLIDO: el Deal honesto no se acepta\n";
    }

    const FieldElement junk = random_element();
    for (size_t i = 0; i < n; ++i) A[i][t + 1] += junk;   // filas de A ya no son de grado t

    const ForgedDeal d = forge_deal(A, B);
    PrivateMessage mine{A[victim], B[victim]};
    ParticipantState P = init_participant(victim, n, t, poc_ctx());
    receive_deal(P, d.bc, mine);

    // ¿La fila de A que P_10 aceptaría es de grado <= t? (no)
    NTL::vec_ZZ_p xs, ys; xs.SetLength(n); ys.SetLength(n);
    for (size_t j = 0; j < n; ++j) { xs[j] = x[j]; ys[j] = A[victim][j]; }
    Uni_Poly row; NTL::interpolate(row, xs, ys);
    // Se mide el FRI (deal_verified), no hon_d: desde la etapa 5 P_10 además
    // rechazaría su fila por grado, y eso ocultaría si el FRI falla o no.
    return P.deal_verified && NTL::deg(row) > (long)t;
}

// ---------------------------------------------------------------------------
// 4) Un Dealer malicioso + una party corrupta (P_1). psi es EXACTAMENTE un
//    polinomio de F_t[X,Y] (así que pasa el FRI), pero la fila de r
//    comprometida para P_1 es basura. El Echo de P_1 hacia P_10 lleva
//    aperturas válidas de psi y de r, P_10 lo acepta y el valor
//    a = psi - alpha*r que deriva NO es phi(x_1, x_10). Desde la etapa 4 el
//    Echo también abre a en la fila de A comprometida (c_phi_Y) y P_10 lo rechaza.
// ---------------------------------------------------------------------------
static bool attack_corrupt_r_row() {
    auto x = points();
    const BivPoly phi = rand_biv_poly(t, random_element());
    const BivPoly r = rand_biv_poly(t);
    Mat A, B;
    evaluate_grid(phi, A);
    evaluate_grid(r, B);
    for (size_t j = 0; j < n; ++j) B[0][j] = random_element();   // fila de r de P_1: basura

    // psi con la r VERDADERA: grado (t,t) exacto, aunque B[0] sea basura.
    const ForgedDeal d = forge_deal(A, B, &phi, &r);

    const size_t victim = 9;   // P_10, honesta
    PrivateMessage mine{A[victim], B[victim]};
    ParticipantState P = init_participant(victim, n, t, poc_ctx());
    receive_deal(P, d.bc, mine);
    if (!P.hon_d) return false;  // si P_10 rechazara el Deal, no hay ataque

    // Echo de P_1: valores coherentes con los compromisos de psi y de r (basura).
    EchoMessage e;
    e.b_ij = B[0][victim];
    e.a_ij = d.W[0][victim] - d.alpha * B[0][victim];
    // Etapa 4: el Echo debe abrir a en la fila 0 de A comprometida (c_phi_Y[0]).
    // El atacante solo tiene esa ruta, que es la de A[0][victim], no la de su a falso.
    e.path_phi = MerkleTree::tree_field(A[0]).path(victim);
    e.path_r = MerkleTree::tree_field(B[0]).path(victim);
    e.path_psi = d.rows[0].path(victim);
    const size_t before = P.V.size();
    receive_echo(P, 0, e);  // por el canal de P_1
    const bool accepted = P.V.size() == before + 1;
    return accepted && e.a_ij != phi.evaluate(x[0], x[victim]);
}

int main() {
    init_field(system_prime());
    int found = 0;
    auto report = [&](const char* name, bool ok) {
        std::cout << (ok ? "ATAQUE OK   " : "sin efecto  ") << name << "\n";
        found += ok;
    };
    report("1) t parties corruptas recuperan el secreto del Dealer", attack_privacy());
    report("2) Echo con posicion cambiada aceptado -> share incorrecta", attack_echo_position_swap());
    report("3) Dealer con filas de grado > t pasa la prueba de proximidad", attack_proximity_proof());
    report("4) psi exacto pero fila de r corrupta: P_10 acepta un punto falso", attack_corrupt_r_row());
    std::cout << "Ataques que siguen funcionando: " << found << " de 4\n";
    // Etapa 6: también es un test de regresión (ctest): falla si algún ataque funciona.
    if (control_failures != 0) std::cout << "Controles fallidos: " << control_failures << "\n";
    return (found == 0 && control_failures == 0) ? 0 : 1;
}
