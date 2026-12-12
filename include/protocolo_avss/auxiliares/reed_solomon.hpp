#ifndef REED_SOLOMON_H
#define REED_SOLOMON_H

#include <cstddef>
#include <optional>
#include <vector>

#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/polynomial.hpp"

/*
 * Decodificación de códigos Reed–Solomon (etapa 5).
 *
 * Una palabra (x_k, y_k)_k es del código RS de grado d si existe f con
 * deg f <= d y f(x_k) = y_k para todo k. El FRI solo garantiza que psi está
 * CERCA del código, no dentro, y un participante corrupto puede reenviar un
 * valor comprometido erróneo. Por eso GetShare ya no interpola t+1 valores
 * cualesquiera: decodifica con todos los que tiene.
 *
 * Los x_k tienen que ser distintos dos a dos.
 */

/*
 * Berlekamp–Welch [WB86]. Busca f con deg f <= degree que coincida con
 * (xs, ys) salvo en a lo sumo max_errors puntos. Si los errores reales son
 * <= max_errors, lo encuentra y es único. Si no existe, devuelve nullopt.
 * Exige xs.size() >= degree + 1 + 2*max_errors (lanza invalid_argument).
 */
std::optional<Uni_Poly> rs_decode(
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys,
    std::size_t degree,
    std::size_t max_errors);

/* Número de puntos k con f(x_k) = y_k. */
std::size_t rs_agreement(
    const Uni_Poly& f,
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys);

/*
 * true si todos los (x_k, y_k) están sobre un mismo polinomio de grado <= degree.
 * Para puntos cualesquiera (p. ej., un subconjunto de participantes):
 * interpola los degree+1 primeros puntos y comprueba el resto.
 */
bool rs_is_codeword(
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys,
    std::size_t degree);

/*
 * Lo mismo sobre el dominio completo x_k = omega^k, k = 0..n-1 (n = ys.size(),
 * potencia de 2), con FFT (cambio 11): ys es del código si y solo si el único
 * polinomio de grado < n que pasa por los n puntos (ntt_interpolate) tiene
 * nulos los coeficientes de grado > degree. O(n log n).
 */
bool rs_is_codeword_on_domain(
    const std::vector<FieldElement>& ys,
    std::size_t degree);

/*
 * true si M (M[i][j] = valor en (omega^i, omega^j), M de n x n) es una palabra
 * del código producto RS (x) RS, es decir, M[i][j] = P(omega^i, omega^j) con
 * P de grado <= degree en X y en Y. Es la comprobación del modo exacto
 * (cambio 10), con FFT (cambio 11):
 *  1. interpola cada fila (n FFT inversas): todas tienen que ser de grado
 *     <= degree, así que M[i][j] = sum_l R[i][l] omega^(jl) con l <= degree;
 *  2. cada columna l <= degree de R tiene que ser de grado <= degree en X
 *     (degree+1 FFT inversas).
 * Equivale a que todas las filas y todas las columnas sean de grado <= degree,
 * y a que la matriz de coeficientes de P solo tenga el bloque (degree+1)^2.
 * O(n^2 log n).
 */
bool rs_is_tensor_codeword(
    const std::vector<std::vector<FieldElement>>& M,
    std::size_t degree);

/*
 * Decodificación en línea (online error correction, Ben-Or–Canetti–Goldreich).
 * Se llama cada vez que llega un valor nuevo. Supone que como mucho
 * max_wrong de los valores son erróneos y devuelve f solo si coincide con
 * al menos degree + 1 + max_wrong de ellos: así coincide con >= degree + 1
 * valores correctos y es necesariamente el polinomio correcto. Si aún no
 * hay bastantes valores correctos, devuelve nullopt (hay que esperar más).
 * Termina en cuanto hay degree + 1 + max_wrong valores correctos.
 */
std::optional<Uni_Poly> rs_online_decode(
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys,
    std::size_t degree,
    std::size_t max_wrong);

#endif // REED_SOLOMON_H
