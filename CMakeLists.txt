cmake_minimum_required(VERSION 3.20)
project(dkg_avss LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_path(NTL_INCLUDE_DIR NAMES NTL/ZZ_p.h REQUIRED)
find_library(NTL_LIBRARY NAMES ntl NTL REQUIRED)
find_library(GMP_LIBRARY NAMES gmp REQUIRED)

set(AVSS_CORE_SOURCES
    src/protocolo_avss/auxiliares/field.cpp
    src/protocolo_avss/auxiliares/domain.cpp
    src/protocolo_avss/auxiliares/transcript.cpp
    src/protocolo_avss/auxiliares/fri_bivariate.cpp
    src/protocolo_avss/auxiliares/polynomial.cpp
    src/protocolo_avss/auxiliares/merkle.cpp
    src/protocolo_avss/auxiliares/reed_solomon.cpp
    src/protocolo_avss/auxiliares/ntt.cpp
    src/protocolo_avss/deal.cpp
    src/protocolo_avss/getshare.cpp
    src/avss.cpp
)

add_library(avss_core STATIC ${AVSS_CORE_SOURCES})

target_include_directories(avss_core PUBLIC
    include
    ${NTL_INCLUDE_DIR}
)

target_link_libraries(avss_core PUBLIC
    ${NTL_LIBRARY}
    ${GMP_LIBRARY}
)

if(WIN32)
    target_link_libraries(avss_core PUBLIC bcrypt)
endif()

add_executable(avss_demo avss_main.cpp)
target_link_libraries(avss_demo PRIVATE avss_core)

add_executable(dkg_demo dkg_main.cpp src/dkg.cpp)
target_link_libraries(dkg_demo PRIVATE avss_core)

include(CTest)
if(BUILD_TESTING)
    function(add_dkg_scenario_test target source)
        add_executable(${target} ${source} src/dkg.cpp)
        target_link_libraries(${target} PRIVATE avss_core)
        add_test(NAME ${target} COMMAND ${target})
    endfunction()

    add_dkg_scenario_test(test_three_invalid_dealers tests/three_invalid_dealers.cpp)
    add_dkg_scenario_test(test_three_echo_withholders tests/three_echo_withholders.cpp)
    add_dkg_scenario_test(test_three_forged_echoes tests/three_forged_echoes.cpp)
    add_dkg_scenario_test(test_three_equivocating_echoes tests/three_equivocating_echoes.cpp)
    add_dkg_scenario_test(test_three_premature_ready tests/three_premature_ready.cpp)
    add_dkg_scenario_test(test_three_bad_rows tests/three_bad_rows.cpp)
    add_dkg_scenario_test(test_three_late_deals tests/three_late_deals.cpp)

    add_executable(test_merkle_position_binding tests/merkle_position_binding.cpp)
    target_link_libraries(test_merkle_position_binding PRIVATE avss_core)
    add_test(NAME test_merkle_position_binding COMMAND test_merkle_position_binding)

    add_executable(test_domain_parameters tests/domain_parameters.cpp)
    target_link_libraries(test_domain_parameters PRIVATE avss_core)
    add_test(NAME test_domain_parameters COMMAND test_domain_parameters)

    add_executable(test_transcript_binding tests/transcript_binding.cpp)
    target_link_libraries(test_transcript_binding PRIVATE avss_core)
    add_test(NAME test_transcript_binding COMMAND test_transcript_binding)

    add_executable(test_fri_bivariate tests/fri_bivariate.cpp)
    target_link_libraries(test_fri_bivariate PRIVATE avss_core)
    add_test(NAME test_fri_bivariate COMMAND test_fri_bivariate)

    add_executable(test_echo_binding tests/echo_binding.cpp)
    target_link_libraries(test_echo_binding PRIVATE avss_core)
    add_test(NAME test_echo_binding COMMAND test_echo_binding)

    add_executable(test_reed_solomon tests/reed_solomon.cpp)
    target_link_libraries(test_reed_solomon PRIVATE avss_core)
    add_test(NAME test_reed_solomon COMMAND test_reed_solomon)

    add_executable(test_getshare_decoding tests/getshare_decoding.cpp)
    target_link_libraries(test_getshare_decoding PRIVATE avss_core)
    add_test(NAME test_getshare_decoding COMMAND test_getshare_decoding)

    add_executable(test_echo_robustness tests/echo_robustness.cpp)
    target_link_libraries(test_echo_robustness PRIVATE avss_core)
    add_test(NAME test_echo_robustness COMMAND test_echo_robustness)

    add_executable(test_exact_mode tests/exact_mode.cpp)
    target_link_libraries(test_exact_mode PRIVATE avss_core)
    add_test(NAME test_exact_mode COMMAND test_exact_mode)

    add_executable(test_ntt tests/ntt.cpp)
    target_link_libraries(test_ntt PRIVATE avss_core)
    add_test(NAME test_ntt COMMAND test_ntt)

    # Las 4 PoC de la auditoría como test de regresión: falla si algún ataque funciona.
    add_executable(test_poc_attacks audit/poc_attacks.cpp)
    target_link_libraries(test_poc_attacks PRIVATE avss_core)
    add_test(NAME test_poc_attacks COMMAND test_poc_attacks)
endif()

foreach(target avss_core avss_demo dkg_demo)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra)
    endif()
endforeach()

if(BUILD_TESTING)
    foreach(target test_three_invalid_dealers test_three_echo_withholders
                   test_three_forged_echoes test_three_equivocating_echoes
                   test_three_premature_ready test_merkle_position_binding
                   test_domain_parameters test_transcript_binding
                   test_fri_bivariate test_echo_binding
                   test_reed_solomon test_getshare_decoding
                   test_three_bad_rows test_three_late_deals
                   test_echo_robustness test_poc_attacks test_exact_mode test_ntt)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4)
        else()
            target_compile_options(${target} PRIVATE -Wall -Wextra)
        endif()
    endforeach()
endif()
