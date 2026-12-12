#ifndef MERKLE_H
#define MERKLE_H

#include <array>
#include <vector>
#include <cstdint>
#include <cstddef>
#include "protocolo_avss/auxiliares/field.hpp"

constexpr size_t HASH_SIZE = 32; // 32 bytes = 256 bits para SHA-256
using Hash_type = std::array<uint8_t, HASH_SIZE>;
using Commitment = Hash_type;

/*
 * Función hash estándar H: {0,1}* -> {0,1}^256.
 * Recibe el mensaje data, de longitud arbitraria, y su tamaño len
 * y devuelve su hash SHA-256 de 32 bytes.
 */
Hash_type hash_bytes(const uint8_t* data, size_t len);

/*
 * Separación de dominios entre hojas y nodos internos (como en RFC 6962):
 *   hoja = H(0x00 || dato)        nodo = H(0x01 || izquierdo || derecho)
 * Así el hash de una hoja nunca puede coincidir con el de un nodo interno
 * y no se puede presentar un nodo interno como si fuera una hoja.
 */
constexpr uint8_t MERKLE_LEAF_PREFIX = 0x00;
constexpr uint8_t MERKLE_NODE_PREFIX = 0x01;

// Hoja Merkle de una cadena de bytes arbitraria: H(0x00 || data).
Hash_type hash_leaf(const uint8_t* data, size_t len);

/*
 * Hoja Merkle de un elemento de F_p: lo convierte en una cadena de bytes
 * de tamaño fijo y aplica hash_leaf.
 */
Hash_type hash_element(const FieldElement& x);

/*
 * Nodo interno: H(0x01 || left || right).
 * El orden importa: hash_node(A,B) no es igual a hash_node(B,A).
 */
Hash_type hash_node(const Hash_type& left, const Hash_type& right);

/*
 * Ruta Merkle: solo los hermanos, desde el nivel de las hojas hasta la raíz.
 * No incluye el lado (izquierdo/derecho) de cada hermano: el verificador lo
 * deduce de la posición que espera, de modo que el emisor no pueda elegirla.
 */
struct MerklePath {
    std::vector<Hash_type> siblings;
};

/*
 * Profundidad de un árbol con n_leaves hojas (rellenado a la siguiente
 * potencia de 2): número de hermanos que debe tener cualquier ruta válida.
 */
size_t merkle_depth(size_t n_leaves);

namespace MerkleTree {

    // Árbol Merkle que conserva todos sus niveles
    struct Tree {
        // Niveles del árbol: levels[0] son las hojas y levels.back() contiene la raíz
        std::vector<std::vector<Hash_type>> levels; 

        // Devuelve la raíz del árbol a partir de sus hojas
        Commitment root() const; 

        /*
         * Recibe la posición de una hoja y 
         * construye su ruta hasta la raíz.
         * Esta prueba criptográfica permite comprobar 
         * que la hoja pertenece al árbol, sin conocer 
         * el resto de los datos.
         */
        MerklePath path(size_t position) const; 
    };

    /* Recibe bloques de 32 bytes (Hash_type)
     * y construye el árbol completo a partir de hojas ya hasheadas.
     */ 
    Tree build(const std::vector<Hash_type>& leaves);

    /*
     * Construye un árbol Merkle a partir de elementos de F_p
     * Aplica hash_element() a los elementos y luego llama a build() 
     * para construir el árbol.
     */ 

    Tree tree_field(const std::vector<FieldElement>& values);

    /* Calcula la raíz del árbol Merkle a partir 
     * de una lista de elementos de F_p, sin almacenar 
     los niveles del árbol completo 
     */ 
    Commitment commit(const std::vector<FieldElement>& values);


} // fin del espacio de nombres MerkleTree

/*
 * Comprueba que `leaf` es la hoja en la posición `index` de un árbol de
 * `n_leaves` hojas cuya raíz es `root` (MT.Verif(c, y, x, pi) del paper).
 *
 * El lado de cada hermano se deduce de los bits de `index` (bit k = 0:
 * el nodo actual es hijo izquierdo en el nivel k). Devuelve false si
 * index >= n_leaves, si la ruta no tiene exactamente merkle_depth(n_leaves)
 * hermanos o si la raíz recalculada no coincide.
 */
bool verify_path(const Commitment& root, const Hash_type& leaf,
                 size_t index, size_t n_leaves, const MerklePath& path);

#endif // MERKLE_H
