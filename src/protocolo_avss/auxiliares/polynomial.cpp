#include "protocolo_avss/auxiliares/polynomial.hpp"
#include <algorithm>

/*
 * Representación: coeffs_X[i] almacena c_i(Y) en
 * P(X,Y)=sum_i X^i c_i(Y). Todos los coeficientes pertenecen a F_p;
 * con rand_biv_poly(t), el grado queda acotado por t en X y por t en Y.
 */

/*
 * Evalúa punto a punto el polinomio bivariado P(X,Y).
 * Primero evalúa cada c_i(Y) en y y luego aplica Horner en X.
 */
FieldElement BivPoly::evaluate(const FieldElement& x, const FieldElement& y) const {
    FieldElement result; 
    for (long i = static_cast<long>(coeffs_X.size()) - 1; i >= 0; --i) {
        FieldElement c_i_at_y;
        NTL::eval(c_i_at_y, coeffs_X[static_cast<size_t>(i)], y);
        result = result * x + c_i_at_y;
    }
    return result;
}

/*
 * Genera aleatoriamente un polinomio de F_t[X,Y]: grado <= t en X y
 * grado <= t en Y, es decir, (t+1)^2 coeficientes X^iY^j con i,j <= t.
 * Cada término se muestrea uniformemente en F_p.
 *
 * No debe usarse grado total <= t (i+j <= t): cada party recibe su fila
 * phi(x_i,Y) y, con los Echo, su columna phi(X,x_i); con grado total,
 * más de t/2 parties coludidas determinan phi por completo y el secreto.
 * La prueba de secreto del paper (Prop. 14) supone grado t en cada variable.
 */
BivPoly rand_biv_poly(size_t t) {
    BivPoly P;
    P.coeffs_X.resize(t + 1);
    for (size_t i = 0; i <= t; ++i) {
        const long degree_bound = static_cast<long>(t);
        for (long j = 0; j <= degree_bound; ++j) {
            NTL::SetCoeff(P.coeffs_X[i], j, random_element());
        }
    }
    return P;
}

/*
 * Genera el polinomio secreto phi(X,Y).
 * Primero genera los demás coeficientes al azar y fija el coeficiente
 * de X^0Y^0 al secreto s, de modo que phi(0,0)=s.
 */
BivPoly rand_biv_poly(size_t t, const FieldElement& a_00) {
    BivPoly P = rand_biv_poly(t);
    NTL::SetCoeff(P.coeffs_X[0], 0, a_00);
    return P;
}

/*
 * Suma dos polinomios bivariados, sumando
 * término a término sus polinomios univariados. 
 * Ajusta automáticamente el vector resultado a la dimensión 
 * máxima y rellena con el polinomio cero para cubrir 
 * las diferencias de grado.
 */
BivPoly add(const BivPoly& a, const BivPoly& b) {
    BivPoly result;
    size_t max_size = std::max(a.coeffs_X.size(), b.coeffs_X.size());
    result.coeffs_X.resize(max_size);
    Uni_Poly zero; 
    for (size_t i = 0; i < max_size; ++i) {
        const Uni_Poly& ai = (i < a.coeffs_X.size()) ? a.coeffs_X[i] : zero;
        const Uni_Poly& bi = (i < b.coeffs_X.size()) ? b.coeffs_X[i] : zero;
        result.coeffs_X[i] = ai + bi;
    }
    return result;
}

/*
 * Multiplica un polinomio bivariado por un escalar,
 * multiplicando por él cada coeficiente de X^i.
 */
BivPoly scalar_mul(const BivPoly& p, const FieldElement& scalar) {
    BivPoly result;
    result.coeffs_X.resize(p.coeffs_X.size());
    for (size_t i = 0; i < p.coeffs_X.size(); ++i) {
        NTL::mul(result.coeffs_X[i], p.coeffs_X[i], scalar);
    }
    return result;
}
