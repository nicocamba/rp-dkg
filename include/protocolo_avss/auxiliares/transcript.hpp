#ifndef TRANSCRIPT_H
#define TRANSCRIPT_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <NTL/ZZ.h>

#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/merkle.hpp"

/*
 * Transcript de Fiat–Shamir (etapa 1, ver Registro_de_cambios.pdf).
 *
 * Transformación de un protocolo interactivo público en no interactivo
 * [BCS16]: cada reto del verificador se sustituye por un hash de TODO lo
 * anterior: el enunciado público (sesión, Dealer, n, t, p, puntos) y todos
 * los mensajes previos del probador (compromisos). Así el probador no
 * puede elegir un reto favorable ni reutilizar una prueba en otro contexto.
 *
 * Implementación: un estado de 32 bytes encadenado con SHA-256.
 *   absorb:    S <- H(0x02 || S || 'A' || len(label) || label || len(data) || data)
 *   squeeze:   out = H(0x03 || S || len(label) || label)
 *              S <- H(0x02 || S || 'C' || len(label) || label || 32 || out)
 * Las longitudes (8 bytes, big-endian) hacen la codificación inyectiva:
 * absorb("ab","c") y absorb("a","bc") dan estados distintos. Los prefijos
 * 0x02/0x03 separan estos hashes de las hojas (0x00) y nodos (0x01) Merkle.
 * Cada reto se absorbe de vuelta, así que dos retos seguidos con la misma
 * etiqueta son distintos y cada uno queda ligado a los anteriores.
 */
class Transcript {
public:
    explicit Transcript(const std::string& protocol_label);

    void absorb_bytes(const std::string& label, const uint8_t* data, std::size_t len);
    void absorb_u64(const std::string& label, uint64_t value);
    void absorb_zz(const std::string& label, const NTL::ZZ& value);
    // Codificación de longitud fija: NumBytes(p) bytes, little-endian.
    void absorb_field(const std::string& label, const FieldElement& value);
    void absorb_fields(const std::string& label, const std::vector<FieldElement>& values);
    void absorb_commitment(const std::string& label, const Commitment& c);
    void absorb_commitments(const std::string& label, const std::vector<Commitment>& cs);

    // 32 bytes pseudoaleatorios ligados a todo lo absorbido hasta ahora.
    Hash_type challenge_bytes(const std::string& label);

    /*
     * Elemento de F_p: 256 bits reducidos módulo p (p < 2^128). La distancia
     * a la distribución uniforme es como mucho p / 2^256 < 2^-128.
     */
    FieldElement challenge_field(const std::string& label);

    /*
     * Índice uniforme en [0, bound) por muestreo con rechazo sobre 64 bits
     * (sin el sesgo de "x mod bound"). Lanza std::invalid_argument si bound == 0.
     */
    std::size_t challenge_index(const std::string& label, std::size_t bound);
    std::vector<std::size_t> challenge_indices(
        const std::string& label, std::size_t count, std::size_t bound);

    const Hash_type& state() const { return state_; }

private:
    Hash_type state_;
    void update(uint8_t op, const std::string& label, const uint8_t* data, std::size_t len);
};

#endif // TRANSCRIPT_H
