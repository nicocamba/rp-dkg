#include "protocolo_avss/deal.hpp"
#include <NTL/ZZ.h>
#include <NTL/ZZ_p.h>
#include <stdexcept>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/ntt.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

ProximityMode default_proximity_mode(size_t n) {
    return n < FRI_MIN_PARTICIPANTS ? ProximityMode::Exact : ProximityMode::Fri;
}

const char* proximity_mode_name(ProximityMode mode) {
    return mode == ProximityMode::Exact ? "exact" : "FRI";
}

size_t avss_fri_query_count(size_t n, size_t t) {
    return fri_query_count(n, t, SYSTEM_SECURITY_BITS);
}

Transcript start_avss_transcript(
    const AvssSessionContext& ctx,
    size_t n,
    size_t t,
    const std::vector<FieldElement>& x_coords
) {
    Transcript tr("DKG-AVSS-bivariate/v4");
    tr.absorb_bytes("session_id", ctx.session_id.data(), ctx.session_id.size());
    tr.absorb_u64("dealer_index", ctx.dealer_index);
    tr.absorb_u64("proximity_mode", static_cast<uint64_t>(ctx.proximity));
    tr.absorb_u64("n", n);
    tr.absorb_u64("t", t);
    tr.absorb_zz("p", NTL::ZZ_p::modulus());
    tr.absorb_fields("x_coords", x_coords);
    return tr;
}

FieldElement derive_alpha(
    Transcript& tr,
    const std::vector<Commitment>& c_phi_Y,
    const std::vector<Commitment>& c_r_Y
) {
    tr.absorb_commitments("c_phi_Y", c_phi_Y);
    tr.absorb_commitments("c_r_Y", c_r_Y);
    // Cambio 12: alpha != 0. Con alpha = 0, psi = phi y publicar psi (o
    // abrirlo en el FRI) revelaría phi, y con él el secreto. Si sale 0
    // (probabilidad 1/p) se saca el reto siguiente, que depende del anterior;
    // el Dealer y los participantes rehacen el mismo transcript y llegan al mismo alpha.
    FieldElement alpha;
    do alpha = tr.challenge_field("alpha"); while (NTL::IsZero(alpha));
    return alpha;
}

void absorb_psi_commitments(
    Transcript& tr,
    const std::vector<Commitment>& c_psi_Y
) {
    tr.absorb_commitments("c_psi_Y", c_psi_Y);
}

DealResult run_deal(
    const FieldElement& secret,
    size_t n,
    size_t t,
    const AvssSessionContext& ctx
) {
    if (n < t + 1)
        throw std::invalid_argument("Deal error: n must be at least t+1.");
    // Dominio canónico x_i = omega^i (lanza si n no es potencia de 2).
    const std::vector<FieldElement> x_coords = make_evaluation_points(n);

    // phi(X,Y) en F_t[X,Y] con phi(0,0) = s, y su máscara r(X,Y) en F_t[X,Y].
    BivPoly phi = rand_biv_poly(t, secret);
    BivPoly r = rand_biv_poly(t);

    // A[i][j] = phi(x_i,x_j) (subshares), B[i][j] = r(x_i,x_j) (máscara).
    // Con FFT (cambio 11): O(n^2 log n) en vez de O(n^2 t^2) punto a punto.
    const std::vector<std::vector<FieldElement>> matrix_a = evaluate_on_grid(phi, n);
    const std::vector<std::vector<FieldElement>> matrix_b = evaluate_on_grid(r, n);

    // Compromiso de cada fila de B: c_r(x_i, Y).
    std::vector<Commitment> c_r_Y(n);
    for (size_t i = 0; i < n; ++i)
        c_r_Y[i] = MerkleTree::commit(matrix_b[i]);

    // Compromiso de cada fila de A: c_phi(x_i, Y). Se publican todas (etapa 4)
    // para que cada a_{j,i} de un Echo pueda abrirse contra la fila j.
    std::vector<Commitment> c_phi_Y(n);
    for (size_t i = 0; i < n; ++i)
        c_phi_Y[i] = MerkleTree::commit(matrix_a[i]);

    // Fiat–Shamir: enunciado público, luego filas de phi y de r, y de ahí alpha.
    Transcript tr = start_avss_transcript(ctx, n, t, x_coords);
    const FieldElement alpha = derive_alpha(tr, c_phi_Y, c_r_Y);

    // psi = phi + alpha r, evaluado en la rejilla: W[i][j] = A[i][j] + alpha B[i][j].
    std::vector<std::vector<FieldElement>> psi_mat(n, std::vector<FieldElement>(n));
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < n; ++j)
            psi_mat[i][j] = matrix_a[i][j] + alpha * matrix_b[i][j];

    DealResult res;
    res.broadcast_data.c_phi_Y = std::move(c_phi_Y);
    res.broadcast_data.c_r_Y = std::move(c_r_Y);

    if (ctx.proximity == ProximityMode::Exact) {
        // Modo exacto (cambio 10): se publica psi entero y cualquiera
        // comprueba que todas sus filas y columnas son de grado <= t.
        res.broadcast_data.psi = std::move(psi_mat);
    } else {
        // Árbol de cada fila de psi: c_psi(x_i, Y). Son a la vez lo que cada P_i
        // comprueba con su fila y la capa 0 del FRI.
        std::vector<MerkleTree::Tree> row_trees_psi(n);
        std::vector<Commitment> c_psi_Y(n);
        for (size_t i = 0; i < n; ++i) {
            row_trees_psi[i] = MerkleTree::tree_field(psi_mat[i]);
            c_psi_Y[i] = row_trees_psi[i].root();
        }

        // FRI bivariado [ABN23, Sec. 7.3] sobre psi, continuando el transcript.
        absorb_psi_commitments(tr, c_psi_Y);
        res.broadcast_data.pi = fri_prove(psi_mat, row_trees_psi, t + 1, avss_fri_query_count(n, t), tr);
        res.broadcast_data.c_psi_Y = std::move(c_psi_Y);
    }

    // Cada P_i recibe su fila de A y de B.
    res.private_data.resize(n);
    for (size_t i = 0; i < n; ++i) {
        res.private_data[i].a_i = matrix_a[i];
        res.private_data[i].b_i = matrix_b[i];
    }
    return res;
}
