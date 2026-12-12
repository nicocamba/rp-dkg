// Etapa 6: robustez del Echo (problemas 4 y 5 del registro).
//  - El emisor lo da el canal, no el mensaje.
//  - El emisor se marca como visto solo cuando su Echo es válido.
//  - Los Echo que llegan antes que el Deal se guardan y se verifican después.
//  - El Deal se procesa una sola vez.
#include <iostream>
#include <string>
#include <vector>

#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

AvssSessionContext test_ctx() {
    AvssSessionContext ctx;
    ctx.session_id = {'r', 'o', 'b', 'u', 's', 't'};
    ctx.dealer_index = 0;
    return ctx;
}

struct Honest {
    DealResult deal;
    std::vector<std::vector<EchoMessage>> E;  // E[s]: Echo de P_s, sin el destinatario s
    EchoMessage echo(std::size_t s, std::size_t r) const { return E[s][r < s ? r : r - 1]; }
};

Honest honest_run() {
    Honest h;
    h.deal = run_deal(random_element(), n, t, test_ctx());
    h.E.resize(n);
    for (std::size_t i = 0; i < n; ++i) {
        ParticipantState p = init_participant(i, n, t, test_ctx());
        h.E[i] = receive_deal(p, h.deal.broadcast_data, h.deal.private_data[i]).echoes;
    }
    return h;
}

ParticipantState with_deal(const Honest& h, std::size_t i) {
    ParticipantState p = init_participant(i, n, t, test_ctx());
    receive_deal(p, h.deal.broadcast_data, h.deal.private_data[i]);
    return p;
}

FieldElement one() {
    FieldElement x;
    NTL::conv(x, 1L);
    return x;
}

// Problema 4: un Echo inválido ya no bloquea al emisor.
void test_seen_after_verification(const Honest& h) {
    const std::size_t victim = 9;
    ParticipantState p = with_deal(h, victim);

    EchoMessage broken = h.echo(1, victim);
    broken.a_ij += one();  // p. ej., alterado en tránsito
    check(!receive_echo(p, 1, broken) && p.V.size() == 1, "Echo inválido de P_2: rechazado");
    receive_echo(p, 1, h.echo(1, victim));
    check(p.V.size() == 2, "el Echo válido de P_2 que llega después SÍ se acepta (antes quedaba bloqueado)");

    receive_echo(p, 1, h.echo(1, victim));
    check(p.V.size() == 2, "un segundo Echo válido de P_2 no cuenta dos veces");
}

// Problema 4: nadie puede mandar un Echo en nombre de otro.
void test_sender_from_channel(const Honest& h) {
    const std::size_t victim = 9;
    ParticipantState p = with_deal(h, victim);

    // P_1 reenvía por SU canal el Echo (válido) que P_6 mandó a P_10.
    check(!receive_echo(p, 0, h.echo(5, victim)) && p.V.size() == 1,
          "P_1 no puede hacer pasar el Echo de P_6 como suyo (rutas de otra fila)");
    receive_echo(p, 5, h.echo(5, victim));
    check(p.V.size() == 2 && p.V.back().from_index == 5, "el Echo real de P_6 se acepta después");

    check(!receive_echo(p, victim, h.echo(1, victim)) && p.V.size() == 2, "un Echo por el propio canal se ignora");
    check(!receive_echo(p, n, h.echo(1, victim)) && p.V.size() == 2, "un emisor fuera de rango se ignora");
}

// Problema 5: los Echo que llegan antes que el Deal se guardan.
void test_echo_before_deal(const Honest& h) {
    const std::size_t victim = 9;
    ParticipantState p = init_participant(victim, n, t, test_ctx());
    bool any_ready = false;
    for (std::size_t s = 0; s < n; ++s)
        if (s != victim) any_ready = receive_echo(p, s, h.echo(s, victim)) || any_ready;
    check(!any_ready && p.V.empty(), "antes del Deal: los Echo no cuentan todavía");

    const DealResponse r = receive_deal(p, h.deal.broadcast_data, h.deal.private_data[victim]);
    check(p.V.size() == n, "al llegar el Deal se verifican los n-1 Echo guardados (|V| = n)");
    check(r.send_ready && p.ready_sent, "y como |V| >= n - t, receive_deal indica que hay que mandar Ready");
    check(r.echoes.size() == n - 1, "y P_10 manda sus propios Echo");

    // Un Echo inválido guardado se descarta al verificarlo.
    ParticipantState q = init_participant(victim, n, t, test_ctx());
    EchoMessage broken = h.echo(2, victim);
    broken.b_ij += one();
    receive_echo(q, 2, broken);
    receive_echo(q, 3, h.echo(3, victim));
    receive_deal(q, h.deal.broadcast_data, h.deal.private_data[victim]);
    check(q.V.size() == 2 && !q.seen_echo[2] && q.seen_echo[3],
          "del buffer: el Echo inválido de P_3 se descarta y el válido de P_4 se acepta");
    receive_echo(q, 2, h.echo(2, victim));
    check(q.V.size() == 3, "P_3 aún puede mandar su Echo válido después");
}

// El Deal se procesa una sola vez; un Deal rechazado descarta los Echo.
void test_deal_once(const Honest& h) {
    const std::size_t victim = 9;
    ParticipantState p = with_deal(h, victim);
    const DealResponse again = receive_deal(p, h.deal.broadcast_data, h.deal.private_data[victim]);
    check(again.echoes.empty() && p.V.size() == 1, "un Deal repetido se ignora (no duplica el valor propio)");

    BroadcastMessage bad = h.deal.broadcast_data;
    bad.psi[0][0] += one();  // modo exacto (por defecto): un valor de psi fuera del código
    ParticipantState q = init_participant(victim, n, t, test_ctx());
    receive_deal(q, bad, h.deal.private_data[victim]);
    receive_echo(q, 1, h.echo(1, victim));
    check(!q.deal_verified && q.V.empty(), "si la prueba de proximidad falla, el Deal se rechaza y los Echo se descartan");
}

// Quien recibe una fila mala (hon_d = 0) usa el buffer igual, pero no manda Ready por Echo.
void test_bad_row_with_buffer(const Honest& h) {
    const std::size_t victim = 9;
    ParticipantState p = init_participant(victim, n, t, test_ctx());
    for (std::size_t s = 0; s < n; ++s)
        if (s != victim) receive_echo(p, s, h.echo(s, victim));
    PrivateMessage wrong = h.deal.private_data[victim];
    wrong.a_i[0] += one();
    const DealResponse r = receive_deal(p, h.deal.broadcast_data, wrong);
    check(!p.hon_d && r.echoes.empty() && !r.send_ready && p.V.size() == n - 1,
          "fila mala + Echo previos: hon_d = 0, sin Echo ni Ready, pero |V| = n - 1");
    for (std::size_t s = 0; s <= 2 * t; ++s) receive_rdy(p, s);
    check(reconstruct(p).has_value(), "y con 2t+1 Ready obtiene su share");
}

} // namespace

int main() {
    init_field(system_prime());
    const Honest h = honest_run();
    test_seen_after_verification(h);
    test_sender_from_channel(h);
    test_echo_before_deal(h);
    test_deal_once(h);
    test_bad_row_with_buffer(h);
    std::cout << (failures == 0 ? "\nAll Echo robustness checks passed.\n"
                                : "\nSome Echo robustness checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}
