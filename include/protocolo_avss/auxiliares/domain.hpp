#ifndef DOMAIN_H
#define DOMAIN_H

#include <cstddef>
#include <vector>

#include "protocolo_avss/auxiliares/field.hpp"

/*
 * Dominio de evaluación del AVSS (etapa 0).
 *
 * Antes (Lyna) los puntos públicos eran 1, 2, ..., n. Ahora son las raíces
 * n-ésimas de la unidad L = {omega^0, omega^1, ..., omega^(n-1)}, con omega
 * de orden exactamente n. Es el dominio que necesita el FRI: elevar al
 * cuadrado manda L en el subgrupo de orden n/2, y x y -x = omega^(n/2)*x
 * caen en el mismo punto (base del plegado de [ABN23]).
 *
 * El punto 0 no está en L, así que phi(0,0) (el secreto) nunca se reparte.
 */

bool is_power_of_two(std::size_t n);

/*
 * Raíz primitiva de orden `order` (potencia de 2, divisor de p-1): un
 * omega con omega^order = 1 y omega^(order/2) = -1. Lanza std::invalid_argument
 * si `order` no es potencia de 2 o el cuerpo no tiene subgrupo de ese orden.
 * El cuerpo debe estar inicializado (init_field) con el primo del sistema.
 */
FieldElement root_of_unity(std::size_t order);

/* Puntos públicos x_i = omega^i, i = 0..n-1, con omega = root_of_unity(n). */
std::vector<FieldElement> make_evaluation_points(std::size_t n);

/*
 * Interpolación de Lagrange en 0 con los `count` primeros puntos:
 * f(0) = sum_i y_i * prod_{j != i} (-x_j) / (x_i - x_j).
 * (Antes estaba duplicada en avss.cpp y dkg.cpp.)
 */
FieldElement interpolate_at_zero(
    const std::vector<FieldElement>& x_coords,
    const std::vector<FieldElement>& values,
    std::size_t count);

#endif // DOMAIN_H
