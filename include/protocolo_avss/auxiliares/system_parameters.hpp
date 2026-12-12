#ifndef SYSTEM_PARAMETERS_H
#define SYSTEM_PARAMETERS_H

#include <cstddef>
#include <NTL/ZZ.h>

/*
 * Parámetros del sistema (etapa 0, ver Registro_de_cambios.pdf).
 *
 * El FRI bivariado del paper [ABN23, Sec. 7.3] exige:
 *   - n potencia de 2: el dominio de evaluación es el subgrupo
 *     multiplicativo {omega^0, ..., omega^(n-1)} de orden n;
 *   - t+1 potencia de 2: cada plegado divide el grado entre 2 exactamente.
 * El AVSS asíncrono del paper exige n >= 3t+1. Para que GetShare pueda
 * decodificar siempre con hasta t valores erróneos y terminar (etapa 5)
 * pedimos n >= 4t+1.
 * n = 16, t = 3 cumple las tres condiciones (16 >= 13).
 */
inline constexpr std::size_t SYSTEM_PARTICIPANTS = 16;
inline constexpr std::size_t SYSTEM_THRESHOLD = 3;

/*
 * Primo del sistema: p = 2^128 - 2^68 - 2^67 - 2^66 + 1
 *                      = 340282366920938462946865773367900766209.
 * Tiene 128 bits y p - 1 = c * 2^66 con c impar ("FFT-friendly"), así que
 * F_p contiene un subgrupo multiplicativo de orden 2^k para todo k <= 66.
 * (El primo anterior, 2^128 - 159, solo llegaba a 2^5.)
 */
inline NTL::ZZ system_prime() {
    return NTL::to_ZZ("340282366920938462946865773367900766209");
}

// Seguridad estadística objetivo de la prueba de proximidad (FRI): 2^-128.
inline constexpr unsigned SYSTEM_SECURITY_BITS = 128;

// Mayor k tal que 2^k divide a p - 1.
inline constexpr long SYSTEM_TWO_ADICITY = 66;

// 7 no es residuo cuadrático módulo p: 7^((p-1)/2) = -1. Por eso
// 7^((p-1)/N) tiene orden exactamente N para cualquier potencia de 2 N <= 2^66.
inline constexpr long SYSTEM_QUADRATIC_NON_RESIDUE = 7;

#endif // SYSTEM_PARAMETERS_H
