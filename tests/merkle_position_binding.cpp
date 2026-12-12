// Regresión del fallo 2: una apertura Merkle debe probar el valor EN UNA
// POSICIÓN concreta, no "en alguna posición" del árbol.
#include <iostream>
#include <string>
#include <vector>

#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

std::vector<FieldElement> points(std::size_t n) { return make_evaluation_points(n); }

void test_merkle_tree() {
    const std::size_t n = SYSTEM_PARTICIPANTS;
    std::vector<FieldElement> values(n);
    for (auto& v : values) v = random_element();
    const MerkleTree::Tree tree = MerkleTree::tree_field(values);
    const Commitment root = tree.root();

    bool all_honest_ok = true;
    bool all_swaps_rejected = true;
    for (std::size_t i = 0; i < n; ++i) {
        const MerklePath path = tree.path(i);
        all_honest_ok &= verify_path(root, hash_element(values[i]), i, n, path);
        for (std::size_t j = 0; j < n; ++j) {
            // Apertura auténtica de la posición i presentada como posición j.
            if (j != i)
                all_swaps_rejected &= !verify_path(root, hash_element(values[i]), j, n, path);
        }
    }
    check(all_honest_ok, "las n aperturas honestas verifican en su posición");
    check(all_swaps_rejected, "ninguna apertura verifica en otra posición (n*(n-1) casos)");

    const MerklePath p4 = tree.path(4);
    check(!verify_path(root, hash_element(values[4]), n, n, p4),
          "index == n (hoja de relleno) se rechaza");
    std::size_t padded = 1;
    while (padded < n) padded <<= 1;
    check(!verify_path(root, hash_element(values[4]), 4 + padded, n, p4),
          "index fuera de rango con los mismos bits bajos se rechaza");

    MerklePath short_path = p4;
    short_path.siblings.pop_back();
    check(!verify_path(root, hash_element(values[4]), 4, n, short_path),
          "ruta con un hermano de menos se rechaza");

    // Nodo interno del nivel 1 presentado como "hoja" con una ruta más corta.
    MerklePath internal_path;
    for (std::size_t lvl = 1; lvl < p4.siblings.size(); ++lvl)
        internal_path.siblings.push_back(p4.siblings[lvl]);
    check(!verify_path(root, tree.levels[1][2], 2, n, internal_path),
          "un nodo interno no puede abrirse como hoja");

    const Hash_type a = hash_element(values[0]);
    const Hash_type b = hash_element(values[1]);
    std::vector<uint8_t> ab(a.begin(), a.end());
    ab.insert(ab.end(), b.begin(), b.end());
    check(hash_node(a, b) != hash_leaf(ab.data(), ab.size()),
          "separación de dominios: hash_node(a,b) != hash_leaf(a||b)");
}

void test_echo_position_swap() {
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
    const auto x = points(n);
    AvssSessionContext ctx;
    ctx.session_id = {'t', 'e', 's', 't'};
    ctx.dealer_index = 0;
    const DealResult deal = run_deal(random_element(), n, t, ctx);

    std::vector<ParticipantState> parties;
    std::vector<std::vector<EchoMessage>> echoes(n);
    for (std::size_t i = 0; i < n; ++i) {
        parties.push_back(init_participant(i, n, t, ctx));
        echoes[i] = receive_deal(parties[i], deal.broadcast_data, deal.private_data[i]).echoes;
    }
    check(echoes[0].size() == n - 1, "P_1 acepta el Deal honesto");

    // echoes[s] omite al propio emisor: el Echo para el receptor r está en r-1 si r > s.
    auto echo_for = [&](std::size_t sender, std::size_t receiver) {
        return echoes[sender][receiver < sender ? receiver : receiver - 1];
    };

    const std::size_t victim = 9;  // P_10
    const std::size_t v_before = parties[victim].V.size();
    // P_1 envía a P_10 su apertura válida para P_5 (posición 4).
    check(!receive_echo(parties[victim], 0, echo_for(0, 4)) &&
              parties[victim].V.size() == v_before,
          "P_10 rechaza el Echo de P_1 con la posición de P_5");

    // Un Echo honesto de otro emisor sigue aceptándose.
    receive_echo(parties[victim], 1, echo_for(1, victim));
    check(parties[victim].V.size() == v_before + 1,
          "P_10 acepta el Echo honesto de P_2");

    // P_4 recibe como fila A la de P_3: no coincide con c_phi_Y[3].
    PrivateMessage stolen = deal.private_data[3];
    stolen.a_i = deal.private_data[2].a_i;
    ParticipantState p4 = init_participant(3, n, t, ctx);
    check(receive_deal(p4, deal.broadcast_data, stolen).echoes.empty() && !p4.hon_d,
          "receive_deal rechaza una fila A que no es la comprometida para esa party");
}

} // namespace

int main() {
    init_field(system_prime());
    test_merkle_tree();
    test_echo_position_swap();
    std::cout << (failures == 0 ? "\nAll Merkle position checks passed.\n"
                                : "\nSome Merkle position checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}
