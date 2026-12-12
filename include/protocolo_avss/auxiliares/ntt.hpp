#ifndef NTT_H
#define NTT_H

#include <cstddef>
#include <vector>

#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/polynomial.hpp"

/*
 * FFT sobre F_p (NTT, "number-theoretic transform"), radix 2. Cambio 11.
 *
 * Los puntos públicos son x_k = omega^k, k = 0..n-1, con omega de orden n
 * (domain.hpp). Evaluar f(X) = c_0 + c_1 X + ... + c_{n-1} X^{n-1} en todos
 * ellos es la transformada discreta de Fourier:
 *     f(omega^k) = sum_j c_j omega^(jk).
 * La FFT la calcula en O(n log n) en vez de O(n^2): parte f en coeficientes
 * pares e impares, f(X) = f_par(X^2) + X f_impar(X^2), y como (omega^k)^2
 * recorre el dominio de tamaño n/2, resuelve dos problemas de la mitad de
 * tamaño (es el mismo plegado x -> x^2 que usa el FRI).
 *
 * La inversa (interpolar) es la misma transformada con omega^-1, dividida por n.
 *
 * n tiene que ser potencia de 2 (lanza std::invalid_argument si no).
 */

/* (f(omega^0), ..., f(omega^(n-1))) a partir de los coeficientes de f
 * (coeffs.size() <= n; los que faltan se toman como 0). */
std::vector<FieldElement> ntt_evaluate(std::vector<FieldElement> coeffs, std::size_t n);

/* Coeficientes c_0..c_{n-1} del único f de grado < n con f(omega^k) = values[k]. */
std::vector<FieldElement> ntt_interpolate(std::vector<FieldElement> values);

/* Coeficientes de un Uni_Poly como vector (c_0, ..., c_deg). */
std::vector<FieldElement> coefficients(const Uni_Poly& f);

/*
 * M[i][j] = P(omega^i, omega^j), i, j = 0..n-1, en O(n^2 log n).
 * P = sum_i X^i c_i(Y): primero se evalúa cada c_i(Y) en el dominio (t+1 FFT)
 * y después, para cada columna j, el polinomio en X de coeficientes c_i(omega^j)
 * (n FFT). Antes: P.evaluate punto a punto, O(n^2 t^2).
 */
std::vector<std::vector<FieldElement>> evaluate_on_grid(const BivPoly& P, std::size_t n);

#endif // NTT_H
