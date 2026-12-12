// Etapa 1: transcript de Fiat–Shamir. Los retos (alpha y los del FRI) dependen de todo
// el enunciado público (sesión, Dealer, n, t, p, puntos) y de todos los
// compromisos del Dealer, con una codificación sin ambigüedades.
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"
#include "protocolo_avss/auxiliares/transcript.hpp"

namespace {

int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

std::vector<uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }

void test_transcript_object() {
    auto absorb_str = [](Transcript& tr, const std::string& label, const std::string& data) {
        tr.absorb_bytes(label, reinterpret_cast<const uint8_t*>(data.data()), data.size());
    };

    Transcript a("P"), b("P");
    absorb_str(a, "x", "hola"); absorb_str(b, "x", "hola");
    check(a.challenge_field("c") == b.challenge_field("c"),
          "determinista: mismas entradas -> mismo reto");

    Transcript c1("P"), c2("P");
    absorb_str(c1, "ab", "c"); absorb_str(c2, "a", "bc");
    check(c1.state() != c2.state(), "codificación inyectiva: (\"ab\",\"c\") != (\"a\",\"bc\")");

    Transcript d1("P"), d2("P");
    absorb_str(d1, "x", "ab");
    absorb_str(d2, "x", "a"); absorb_str(d2, "x", "b");
    check(d1.state() != d2.state(), "absorber \"ab\" != absorber \"a\" y luego \"b\"");

    Transcript e1("P"), e2("P");
    absorb_str(e1, "x", "1"); absorb_str(e1, "y", "2");
    absorb_str(e2, "y", "2"); absorb_str(e2, "x", "1");
    check(e1.state() != e2.state(), "el orden de absorción importa");

    check(Transcript("P").state() != Transcript("Q").state(),
          "la etiqueta del protocolo separa transcripts");

    Transcript f("P");
    const FieldElement r1 = f.challenge_field("r");
    const FieldElement r2 = f.challenge_field("r");
    check(r1 != r2, "dos retos seguidos con la misma etiqueta son distintos");

    Transcript g1("P"), g2("P");
    g1.challenge_field("alpha");
    absorb_str(g1, "m", "z"); absorb_str(g2, "m", "z");
    check(g1.challenge_field("beta") != g2.challenge_field("beta"),
          "cada reto queda ligado a los retos anteriores");

    Transcript h("P");
    bool in_range = true;
    std::vector<int> hits(16, 0);
    for (int k = 0; k < 2000; ++k) {
        const std::size_t v = h.challenge_index("q", 16);
        in_range &= v < 16;
        if (v < 16) ++hits[v];
    }
    bool all_hit = true;
    for (int x : hits) all_hit &= x > 0;
    check(in_range && all_hit, "challenge_index(16): siempre < 16 y salen los 16 valores");

    Transcript h3("P");
    bool in3 = true;
    for (int k = 0; k < 500; ++k) in3 &= h3.challenge_index("q", 3) < 3;
    check(in3 && Transcript("P").challenge_index("q", 1) == 0,
          "challenge_index con cota no potencia de 2 (3) y cota 1");

    bool threw = false;
    try { Transcript("P").challenge_index("q", 0); } catch (const std::invalid_argument&) { threw = true; }
    check(threw, "challenge_index(0) se rechaza");
}

bool accepts(const DealResult& deal, std::size_t i, const AvssSessionContext& ctx,
             const BroadcastMessage& bc) {
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
    ParticipantState p = init_participant(i, n, t, ctx);
    const auto echoes = receive_deal(p, bc, deal.private_data[i]).echoes;
    return p.hon_d && echoes.size() == n - 1;
}

// Los mismos ataques al contexto y a los compromisos, en los dos modos (cambio 10).
void test_avss_binding(ProximityMode mode) {
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
    const auto x = make_evaluation_points(n);
    const std::string m = std::string("[") + proximity_mode_name(mode) + "] ";

    AvssSessionContext ctx;
    ctx.session_id = bytes("sesion-A");
    ctx.dealer_index = 2;
    ctx.proximity = mode;
    const DealResult deal = run_deal(random_element(), n, t, ctx);
    const BroadcastMessage& bc = deal.broadcast_data;

    bool all = true;
    for (std::size_t i = 0; i < n; ++i) all &= accepts(deal, i, ctx, bc);
    check(all, m + "Deal honesto: las n parties lo aceptan en su sesión y con su Dealer");

    // En modo exacto no hay retos después de alpha, pero alpha cambia y la
    // fila privada a_i + alpha' b_i ya no coincide con la fila de psi publicada.
    AvssSessionContext other_session = ctx;
    other_session.session_id = bytes("sesion-B");
    check(!accepts(deal, 5, other_session, bc),
          m + "el mismo Deal reenviado en OTRA sesión se rechaza");

    AvssSessionContext other_dealer = ctx;
    other_dealer.dealer_index = 7;
    check(!accepts(deal, 5, other_dealer, bc),
          m + "el Deal de P_3 presentado como Deal de P_8 se rechaza");

    AvssSessionContext other_mode = ctx;
    other_mode.proximity = mode == ProximityMode::Exact ? ProximityMode::Fri : ProximityMode::Exact;
    check(!accepts(deal, 5, other_mode, bc), m + "el mismo Deal presentado en el otro modo se rechaza");

    // Fila de r de OTRO participante: no afecta a la comprobación de la fila
    // de P_6, pero cambia alpha.
    BroadcastMessage bad_r = bc;
    bad_r.c_r_Y[0][0] ^= 1;
    check(!accepts(deal, 5, ctx, bad_r), m + "cambiar c_r_Y de otra party se rechaza");

    BroadcastMessage bad_phi = bc;
    bad_phi.c_phi_Y[0][0] ^= 1;
    check(!accepts(deal, 5, ctx, bad_phi), m + "cambiar c_phi_Y de otra party se rechaza");

    if (mode == ProximityMode::Fri) {
        BroadcastMessage bad_psi = bc;
        bad_psi.c_psi_Y[3][7] ^= 1;
        check(!accepts(deal, 5, ctx, bad_psi), m + "cambiar c_psi_Y de otra party se rechaza");

        // alpha y el FRI salen del mismo transcript que rehace cada participante.
        Transcript tr = start_avss_transcript(ctx, n, t, x);
        const FieldElement alpha = derive_alpha(tr, bc.c_phi_Y, bc.c_r_Y);
        absorb_psi_commitments(tr, bc.c_psi_Y);
        const bool fri_ok = fri_verify(bc.pi, bc.c_psi_Y, n, t + 1, avss_fri_query_count(n, t), tr);
        ParticipantState p0 = init_participant(0, n, t, ctx);
        receive_deal(p0, bc, deal.private_data[0]);
        check(p0.alpha == alpha && fri_ok,
              m + "alpha y FRI = retos del transcript (enunciado -> c_phi_Y, c_r_Y -> alpha -> c_psi_Y -> FRI)");
    } else {
        BroadcastMessage bad_psi = bc;
        FieldElement one;
        NTL::conv(one, 1L);
        bad_psi.psi[3][7] += one;
        check(!accepts(deal, 5, ctx, bad_psi), m + "cambiar UN valor de psi de otra party se rechaza");

        Transcript tr = start_avss_transcript(ctx, n, t, x);
        const FieldElement alpha = derive_alpha(tr, bc.c_phi_Y, bc.c_r_Y);
        ParticipantState p0 = init_participant(0, n, t, ctx);
        receive_deal(p0, bc, deal.private_data[0]);
        check(p0.alpha == alpha, m + "alpha = reto del transcript (enunciado -> c_phi_Y, c_r_Y -> alpha)");
    }
}

} // namespace

int main() {
    init_field(system_prime());
    test_transcript_object();
    test_avss_binding(ProximityMode::Exact);
    test_avss_binding(ProximityMode::Fri);
    std::cout << (failures == 0 ? "\nAll transcript checks passed.\n"
                                : "\nSome transcript checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}
