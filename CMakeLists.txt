cmake_minimum_required(VERSION 3.20)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "Use an out-of-source build directory.")
endif()

set(version_source "${CMAKE_CURRENT_SOURCE_DIR}/src/defensive_lab/__init__.py")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${version_source}")
file(STRINGS "${version_source}"
     version_line REGEX "^__version__ = \"[0-9]+\\.[0-9]+\\.[0-9]+\"$")
list(LENGTH version_line version_count)
if(NOT version_count EQUAL 1)
    message(FATAL_ERROR "Expected one semantic version in defensive_lab/__init__.py.")
endif()
string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" lab_version "${version_line}")
project(DefensiveRootkitAnalysisLab VERSION "${lab_version}" LANGUAGES CXX)

include(CTest)
add_subdirectory(native)
