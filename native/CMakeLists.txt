if(WIN32)
    set(platform_reader src/reader_windows.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(platform_reader src/reader_linux.cpp)
else()
    message(FATAL_ERROR "This core has Windows and Linux backends.")
endif()

function(lab_cpp17 target)
    set_target_properties(${target} PROPERTIES
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED YES
        CXX_EXTENSIONS NO
    )
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
        target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        if(MINGW)
            target_link_options(${target} PRIVATE -municode)
        endif()
    endif()
endfunction()

add_library(defensive-lab-core STATIC
    src/error.cpp src/metadata.cpp src/pe_metadata.cpp src/path_policy.cpp src/reader.cpp ${platform_reader})
target_include_directories(defensive-lab-core PUBLIC include)
lab_cpp17(defensive-lab-core)

add_executable(defensive-lab-native src/main.cpp)
target_link_libraries(defensive-lab-native PRIVATE defensive-lab-core)
target_compile_definitions(defensive-lab-native PRIVATE LAB_VERSION="${PROJECT_VERSION}")
lab_cpp17(defensive-lab-native)

if(BUILD_TESTING)
    foreach(case IN ITEMS help version invalid extra empty)
        add_test(NAME native-cli-${case}
            COMMAND "${CMAKE_COMMAND}"
                "-DCLI=$<TARGET_FILE:defensive-lab-native>"
                "-DCASE=${case}"
                "-DEXPECTED_VERSION=${PROJECT_VERSION}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_check.cmake")
        set_tests_properties(native-cli-${case} PROPERTIES TIMEOUT 10)
    endforeach()

    add_executable(native-core-tests tests/static_core_tests.cpp)
    target_link_libraries(native-core-tests PRIVATE defensive-lab-core)
    lab_cpp17(native-core-tests)
    foreach(group IN ITEMS arithmetic serialization)
        add_test(NAME static-${group} COMMAND native-core-tests ${group})
        set_tests_properties(static-${group} PROPERTIES TIMEOUT 10)
    endforeach()

    find_package(Python3 3.12 REQUIRED COMPONENTS Interpreter)
    foreach(group IN ITEMS reader path cli integrity symlink junction hardlink)
        add_test(NAME static-${group}
            COMMAND "${Python3_EXECUTABLE}" -I -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/static_integration.py"
                "$<TARGET_FILE:defensive-lab-native>" "$<TARGET_FILE:native-core-tests>"
                "${PROJECT_SOURCE_DIR}/schemas/file-metadata.schema.json"
                "${PROJECT_VERSION}" "${group}")
        set_tests_properties(static-${group} PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
    endforeach()
endif()

if(BUILD_TESTING)
    add_executable(native-pe-tests tests/pe_unit.cpp)
    target_link_libraries(native-pe-tests PRIVATE defensive-lab-core)
    lab_cpp17(native-pe-tests)
    foreach(group IN ITEMS endian json)
        add_test(NAME pe-${group} COMMAND native-pe-tests ${group})
        set_tests_properties(pe-${group} PROPERTIES TIMEOUT 10)
    endforeach()

    set(LAB_PE_DUMPBIN "" CACHE FILEPATH "Existing DUMPBIN executable")
    set(LAB_PE_FIXTURE_X86 "" CACHE FILEPATH "Self-compiled PE32 fixture")
    set(LAB_PE_FIXTURE_X64 "" CACHE FILEPATH "Self-compiled PE32+ fixture")
    foreach(group IN ITEMS pe32 pe32plus headers sections malformed limits cli integrity independent)
        set(extra_args)
        if(group STREQUAL "independent")
            if(LAB_PE_DUMPBIN AND LAB_PE_FIXTURE_X86 AND LAB_PE_FIXTURE_X64)
                list(APPEND extra_args
                    "--dumpbin=${LAB_PE_DUMPBIN}"
                    "--x86=${LAB_PE_FIXTURE_X86}"
                    "--x64=${LAB_PE_FIXTURE_X64}"
                    "--evidence=${CMAKE_BINARY_DIR}/pe-independent-$<CONFIG>.json")
            endif()
        endif()
        add_test(NAME pe-${group}
            COMMAND "${Python3_EXECUTABLE}" -I -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_integration.py"
                --cli "$<TARGET_FILE:defensive-lab-native>"
                --schema "${PROJECT_SOURCE_DIR}/schemas/pe-metadata.schema.json"
                --golden "${PROJECT_SOURCE_DIR}/tests/expected/pe-synthetic.json"
                --group "${group}" ${extra_args})
        set_tests_properties(pe-${group} PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
    endforeach()
endif()
