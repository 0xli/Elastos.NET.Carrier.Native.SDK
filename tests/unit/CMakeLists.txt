project(carrier-unit-tests C)
include(CarrierDefaults)

set(SRC identity_test.c ../../src/carrier/xeddsa.c)

if(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")
    set(SYSTEM_LIBS pthread m)
endif()

include_directories(
    ../../src/carrier
    ${CARRIER_INT_DIST_DIR}/include)

link_directories(
    ${CARRIER_INT_DIST_DIR}/lib
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier)

if(ENABLE_SHARED)
    add_definitions(-DCRYSTAL_DYNAMIC)
else()
    add_definitions(-DCRYSTAL_STATIC)
endif()

set(LIBS carrier crystal sodium)

add_executable(identity_test ${SRC})
target_link_libraries(identity_test ${LIBS} ${SYSTEM_LIBS})

# friendreq_test: the requester's avatar on a friend request. The OLD 3-field
# schema (packet_v1.fbs) is generated in its own namespace so the test can run
# the shipped reader/verifier/builder against the new packet.c.
add_custom_command(
    OUTPUT packet_v1_generated.h
    COMMAND ${CARRIER_HOST_TOOLS_DIR}/bin/flatcc${CMAKE_EXECUTABLE_SUFFIX}
        --outfile packet_v1_generated.h
        -a "${CMAKE_CURRENT_LIST_DIR}/packet_v1.fbs"
    DEPENDS "${CMAKE_CURRENT_LIST_DIR}/packet_v1.fbs" flatcc-parser)

# Linked against the STATIC libcarrier: the test drives internal symbols
# (packet_*, carrier_notify_friend_request) that the dylib does not export.
add_executable(friendreq_test friendreq_test.c packet_v1_generated.h)
target_include_directories(friendreq_test PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CMAKE_CURRENT_LIST_DIR}/../../src/carrier/dht)
target_compile_definitions(friendreq_test PRIVATE CRYSTAL_STATIC)
target_link_libraries(friendreq_test
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier/libcarrier.a
    cjson libcurl crystal toxcore flatccrt sodium ${SYSTEM_LIBS})
add_dependencies(friendreq_test carrier0)

# peerstr_test: over-long strings in a peer profile / friend request are
# truncated instead of aborting the process (2026-11-24). White-box: compiles
# carrier.c in, so it needs the same include paths as friendreq_test.
add_executable(peerstr_test peerstr_test.c)
target_include_directories(peerstr_test PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CMAKE_CURRENT_LIST_DIR}/../../src/carrier/dht)
target_compile_definitions(peerstr_test PRIVATE CRYSTAL_STATIC)
target_link_libraries(peerstr_test
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier/libcarrier.a
    cjson libcurl crystal toxcore flatccrt sodium ${SYSTEM_LIBS})
add_dependencies(peerstr_test carrier0)

# selfinfo_test: bounded self info -- what the application hands in (self
# info, client info, profile extension, ids, addresses) is length-checked
# before it is copied. White-box like peerstr_test.
add_executable(selfinfo_test selfinfo_test.c)
target_include_directories(selfinfo_test PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CMAKE_CURRENT_LIST_DIR}/../../src/carrier/dht)
target_compile_definitions(selfinfo_test PRIVATE CRYSTAL_STATIC)
target_link_libraries(selfinfo_test
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier/libcarrier.a
    cjson libcurl crystal toxcore flatccrt sodium ${SYSTEM_LIBS})
add_dependencies(selfinfo_test carrier0)

# friendinfo_persist_test: a friend's userinfo is saved when it changes
# (debounced), so a restart that was not a clean exit still has it. Two
# carriers on loopback; white-box like peerstr_test.
add_executable(friendinfo_persist_test friendinfo_persist_test.c)
target_include_directories(friendinfo_persist_test PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CMAKE_CURRENT_LIST_DIR}/../../src/carrier/dht)
target_compile_definitions(friendinfo_persist_test PRIVATE CRYSTAL_STATIC)
target_link_libraries(friendinfo_persist_test
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier/libcarrier.a
    cjson libcurl crystal toxcore flatccrt sodium ${SYSTEM_LIBS})
add_dependencies(friendinfo_persist_test carrier0)

# nonfriend_msg_test: message requests -- an offline message from a non-friend
# goes to carrier_set_nonfriend_message_callback(), 5 per sender per 24 h, and
# never adds a friend (2026-11-30). White-box like peerstr_test.
add_executable(nonfriend_msg_test nonfriend_msg_test.c)
target_include_directories(nonfriend_msg_test PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier
    ${CMAKE_CURRENT_LIST_DIR}/../../src/carrier/dht)
target_compile_definitions(nonfriend_msg_test PRIVATE CRYSTAL_STATIC)
target_link_libraries(nonfriend_msg_test
    ${CMAKE_CURRENT_BINARY_DIR}/../../src/carrier/libcarrier.a
    cjson libcurl crystal toxcore flatccrt sodium ${SYSTEM_LIBS})
add_dependencies(nonfriend_msg_test carrier0)
