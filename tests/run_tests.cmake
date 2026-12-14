# Runs the whole test suite and prints an overall verdict, in the spirit
# of OpenSSL's `make test`: every test is run (a failing test does not stop
# the others), one line per test as it finishes, then a summary -- how
# many of how many passed, which ones failed, and PASS/FAIL. The exit
# status is non-zero if any test failed, so the build that invoked this
# (target run_tests, see CMakeLists.txt) fails too.
#
# Invoked as: cmake -DCTEST=<ctest> -DJOBS=<n> -DCONFIG=<cfg>
#                   -DBUILD_DIR=<builddir> -P run_tests.cmake

set(_cfg)
if(CONFIG)
  set(_cfg -C ${CONFIG})
endif()

set(_failed_log ${BUILD_DIR}/Testing/Temporary/LastTestsFailed.log)
file(REMOVE ${_failed_log})

# Total number of registered tests
execute_process(COMMAND ${CTEST} -N ${_cfg}
                WORKING_DIRECTORY ${BUILD_DIR}
                OUTPUT_VARIABLE _list)
string(REGEX MATCH "Total Tests: ([0-9]+)" _m "${_list}")
set(_total ${CMAKE_MATCH_1})

# Run everything; output goes straight to the terminal
execute_process(COMMAND ${CTEST} --output-on-failure --parallel ${JOBS}
                        ${_cfg}
                WORKING_DIRECTORY ${BUILD_DIR}
                RESULT_VARIABLE _rc)

# Failed tests, one "<number>:<name>" per line
set(_failed_names)
if(EXISTS ${_failed_log})
  file(STRINGS ${_failed_log} _failed_lines)
  foreach(_l IN LISTS _failed_lines)
    string(REGEX REPLACE "^[0-9]+:" "" _n "${_l}")
    list(APPEND _failed_names ${_n})
  endforeach()
endif()
list(LENGTH _failed_names _nfailed)

if(NOT _total)
  set(_total "?")
  set(_passed "?")
else()
  math(EXPR _passed "${_total} - ${_nfailed}")
endif()

message("")
message("==================================================================")
if(_rc EQUAL 0 AND _nfailed EQUAL 0)
  message("  Test suite: PASS -- ${_passed} of ${_total} tests passed")
else()
  message("  Test suite: FAIL -- ${_passed} of ${_total} tests passed, ${_nfailed} failed:")
  foreach(_n IN LISTS _failed_names)
    message("      ${_n}")
  endforeach()
  message("  Details: output of the failed tests above;")
  message("  re-run one with: ctest --test-dir ${BUILD_DIR} -R <name> -V")
endif()
message("==================================================================")

if(NOT _rc EQUAL 0 OR NOT _nfailed EQUAL 0)
  if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.29)
    cmake_language(EXIT 1)   # plain non-zero exit, no "CMake Error" noise
  else()
    message(FATAL_ERROR "test suite failed")
  endif()
endif()
