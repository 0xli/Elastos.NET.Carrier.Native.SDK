project(carrier-express-multinode-test C)

include(CarrierDefaults)
include(CheckIncludeFile)

check_include_file(unistd.h HAVE_UNISTD_H)
if(HAVE_UNISTD_H)
    add_definitions(-DHAVE_UNISTD_H=1)
endif()
check_include_file(getopt.h HAVE_GETOPT_H)
if(HAVE_GETOPT_H)
    add_definitions(-DHAVE_GETOPT_H=1)
endif()
check_include_file(sys/time.h HAVE_SYS_TIME_H)
if(HAVE_SYS_TIME_H)
    add_definitions(-DHAVE_SYS_TIME_H=1)
endif()

# The test calls connector internals (express_enqueue_post_request,
# express_enqueue_pull_messages, packet_*), which the shared library hides
# (-fvisibility=hidden), so it links the static libcarrier.a and its deps.
set(SRC express_multinode_test.c)

add_definitions(-DCARRIER_STATIC -DCRYSTAL_STATIC)

include_directories(
    ../../src/carrier
    ../../src/carrier/dht
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CARRIER_INT_DIST_DIR}/include)

link_directories(
    ${CARRIER_INT_DIST_DIR}/lib)

# Full paths: the bare names (curl, toxcore, ...) are ExternalProject targets
# here, which CMake refuses to link.
set(DEP_LIB_DIR ${CARRIER_INT_DIST_DIR}/lib)
set(LIBS
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier/${CMAKE_STATIC_LIBRARY_PREFIX}carrier${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}crystal${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}cjson${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}curl${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}ssl${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}crypto${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}z${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}toxcore${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}flatccrt${CMAKE_STATIC_LIBRARY_SUFFIX}
    ${DEP_LIB_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}sodium${CMAKE_STATIC_LIBRARY_SUFFIX}
    pthread)

if(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")
    set(LIBS ${LIBS} m)
endif()
if(APPLE)
    # curl 8's macOS init (SCDynamicStoreCopyProxies), see deps/libcurl.
    set(LIBS ${LIBS} "-framework CoreFoundation" "-framework SystemConfiguration")
endif()

add_executable(express_multinode_test ${SRC})
add_dependencies(express_multinode_test carrier-static)
target_link_libraries(express_multinode_test ${LIBS})

# express_parse_test drives the pull parser and the hold store directly by
# including express.c. Built with ASan+UBSan unless EXPRESS_TEST_SANITIZE=OFF.
option(EXPRESS_TEST_SANITIZE "Build express_parse_test with ASan and UBSan" ON)
add_executable(express_parse_test express_parse_test.c)
add_dependencies(express_parse_test carrier-static)
target_include_directories(express_parse_test PRIVATE
    ../../src/carrier
    ../../src/carrier/dht
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CARRIER_INT_DIST_DIR}/include)
target_compile_definitions(express_parse_test PRIVATE CARRIER_BUILD)
target_link_libraries(express_parse_test ${LIBS})
if(EXPRESS_TEST_SANITIZE)
    target_compile_options(express_parse_test PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
    target_link_options(express_parse_test PRIVATE -fsanitize=address,undefined)
endif()

# express_timeout_test runs one real http_do() (connect timeout, low-speed
# abort, total ceiling) against slow_server.py; run_timeout_test.py drives it.
add_executable(express_timeout_test express_timeout_test.c)
add_dependencies(express_timeout_test carrier-static)
target_include_directories(express_timeout_test PRIVATE
    ../../src/carrier
    ../../src/carrier/dht
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CARRIER_INT_DIST_DIR}/include)
target_compile_definitions(express_timeout_test PRIVATE CARRIER_BUILD)
target_link_libraries(express_timeout_test ${LIBS})
