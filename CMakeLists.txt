cmake_minimum_required(VERSION 3.12)

project(ftpsrv C)


#
# Source code
#
set(FTPSRV_POSIX_SRC
    src/cmd.c
    src/io.c
    src/notify.c
    src/self.c
    src/sha256.c
    src/srv.c
)

set(FTPSRV_LINUX_SRC
    ${FTPSRV_POSIX_SRC}
    src/cmd-linux.c
    src/io-linux.c
    src/main-linux.c
    src/self-linux.c
)

set(FTPSRV_PS4_SRC
    ${FTPSRV_POSIX_SRC}
    src/cmd-orbis.c
    src/io-freebsd.c
    src/main-orbis.c
    src/self-orbis.c
)

set(FTPSRV_PS5_SRC
    ${FTPSRV_POSIX_SRC}
    src/cmd-prospero.c
    src/io-freebsd.c
    src/main-prospero.c
    src/self-prospero.c
)


#
# Version info
#
execute_process(
    COMMAND git describe --abbrev=6 --dirty --always --tags
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    OUTPUT_VARIABLE VERSION_TAG
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
add_compile_definitions(VERSION_TAG="${VERSION_TAG}")


#
# Targets
#
if(PS4_PAYLOAD_SDK)
    add_executable(ftpsrv-ps4.elf ${FTPSRV_PS4_SRC})
    target_compile_options(ftpsrv-ps4.elf PRIVATE -Wall -Werror)

elseif(PS5_PAYLOAD_SDK)
    add_executable(ftpsrv-ps5.elf ${FTPSRV_PS5_SRC})
    target_compile_options(ftpsrv-ps5.elf PRIVATE -Wall -Werror)

elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(ftpsrv ${FTPSRV_LINUX_SRC})
    target_compile_options(ftpsrv PRIVATE -Wall -Werror)

else()
    message(FATAL_ERROR "Unsupported target: ${CMAKE_SYSTEM_NAME}")
endif()
