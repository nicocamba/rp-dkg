#ifndef FRI_BIVARIATE_H
#define FRI_BIVARIATE_H

#include <array>
#include <cstddef>
#include <map>
#include <vector>

#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/merkle.hpp"
#include "protocolo_avss/auxiliares/transcript.hpp"

/*
 * FRI bivariado: prueba de proximidad a RS[L,k] (x) RS[L,k]
 * [ABN23, Sec. 7.3, con m = 2], la que pide el paper del AVSS (Def. 5).
 *
 * Afirmación: la función f : L x L -> F_p (en el AVSS, psi evaluado en la
 * rejilla n x n) está a distancia relativa < delta de un polinomio de grado
 * < k en X y < k en Y (en el AVSS, k = t+1).
 *
 * Dominio: L = {omega^0, ..., omega^(n-1)}, omega de orden n (domain.hpp).
 * Se exige n y k potencias de 2 con 2 <= k <= n.
 *
 * PLEGADO (una ronda). Todo f de grado < k_i por variable se escribe
 *   f(X,Y) = g00(X^2,Y^2) + X g10(X^2,Y^2) + Y g01(X^2,Y^2) + XY g11(X^2,Y^2)
 * con cada g de grado < k_i/2 por variable. Con el reto p = (p1, p2):
 *   Fold[f,p](u,v) = g00(u,v) + p1 g10(u,v) + p2 g01(u,v) + p1 p2 g11(u,v),
 * que vive en L^2 x L^2 (4 veces menos puntos) y tiene grado < k_i/2.
 * Localidad: Fold en (x^2, y^2) sale de los 4 valores f(+-x, +-y) (la
 * "fibra"): es el polinomio bilineal que pasa por esos 4 puntos evaluado
 * en (p1, p2). Fórmula explícita en fold_fiber().
 *
 * COMMIT. r = log2(k) rondas. f_0 = f está comprometida fuera (una raíz
 * Merkle por fila: en el AVSS son los c_psi_Y). Para i = 0..r-1:
 * reto p_i del transcript; f_{i+1} = Fold[f_i, p_i]; si i+1 < r se
 * compromete f_{i+1} con un árbol cuyas hojas son FIBRAS (los 4 valores
 * que hacen falta para plegar un punto: una sola ruta por consulta y ronda,
 * idea de dragoon/fri). f_r debe ser constante: el probador envía ese
 * valor beta en claro (variante de [ABN23, Remark 2]).
 *
 * QUERY. ell veces: punto (a,b) uniforme en L x L (del transcript). En cada
 * ronda se abre la fibra que contiene el punto actual, se comprueba que el
 * valor del punto coincide con el plegado de la ronda anterior, se pliega,
 * y el punto pasa a (a^2, b^2). Al final, el plegado debe ser beta.
 *
 * SOUNDNESS [ABN23, Thm. 3; paper AVSS, Prop. 1 y ec. (27)]: si f está a
 * distancia >= delta, el verificador acepta con probabilidad como mucho
 *   4 log n / (2|F|) + (1 - delta + 2 eps log n)^ell.
 * Con delta = ((n-t)^2 - 1)/(6 n^2) y eps = 1/(72 log n) (elección del paper)
 * basta ell >= (lambda + 3) / log2(1 / (1 - delta + 1/36)).
 * Ojo: FRI prueba CERCANÍA (delta), no igualdad exacta: unas pocas
 * posiciones erróneas pueden pasar. Por eso GetShare tendrá que decodificar
 * (etapa 5).
 */

// delta = ((n-t)^2 - 1) / (6 n^2), radio de proximidad que usa el paper.
double fri_proximity_delta(std::size_t n, std::size_t t);

// Número de consultas para error <= 2^-security_bits (fórmula de arriba).
std::size_t fri_query_count(std::size_t n, std::size_t t, unsigned security_bits);

/*
 * Plegado de una fibra. values[s] con s = sx + 2*sy, donde sx = 1 indica -x
 * y sy = 1 indica -y: values = { f(x,y), f(-x,y), f(x,-y), f(-x,-y) }.
 * Devuelve Fold[f,p](x^2, y^2).
 */
FieldElement fold_fiber(const std::array<FieldElement, 4>& values,
                        const FieldElement& x, const FieldElement& y,
                        const FieldElement& p1, const FieldElement& p2);

// Hoja Merkle de una fibra de una capa i >= 1: hash_leaf de los 4 valores.
Hash_type hash_fiber(const std::array<FieldElement, 4>& values);

// Apertura de una fibra de la capa 0: 4 valores con sus rutas en los árboles de fila.
struct FriLayer0Opening {
    std::array<FieldElement, 4> values;
    std::array<MerklePath, 4> paths;
};

// Apertura de una fibra de una capa i >= 1: una hoja (4 valores) y su ruta.
struct FriLayerOpening {
    std::array<FieldElement, 4> values;
    MerklePath path;
};

struct FriProof {
    // Raíces de las capas f_1, ..., f_{r-1}.
    std::vector<Commitment> layer_roots;
    // Valor constante de f_r.
    FieldElement final_value;
    // Fibras abiertas, sin repetir, indexadas por fa * (N_i/2) + fb.
    std::map<std::size_t, FriLayer0Opening> layer0;
    std::vector<std::map<std::size_t, FriLayerOpening>> layers;  // capas 1..r-1
};

/*
 * Probador. evals[a][b] = f(omega^a, omega^b), y row_trees[a] es el árbol de
 * la fila a (hojas hash_element(evals[a][b])), cuyas raíces ya están en el
 * transcript. Continúa el transcript: retos p_i, raíces de capas, beta y
 * consultas.
 */
FriProof fri_prove(const std::vector<std::vector<FieldElement>>& evals,
                   const std::vector<MerkleTree::Tree>& row_trees,
                   std::size_t k, std::size_t num_queries, Transcript& tr);

/*
 * Verificador. row_roots[a] = raíz comprometida de la fila a (ya absorbida
 * en el transcript, en el mismo orden que hizo el probador). Rechaza
 * pruebas mal formadas, rutas Merkle inválidas, plegados incoherentes,
 * beta incorrecto y fibras abiertas que no corresponden a ninguna consulta.
 */
bool fri_verify(const FriProof& proof,
                const std::vector<Commitment>& row_roots,
                std::size_t n, std::size_t k, std::size_t num_queries,
                Transcript& tr);

#endif // FRI_BIVARIATE_H
