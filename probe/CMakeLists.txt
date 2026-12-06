cmake_minimum_required(VERSION 3.16.3)

project(probe C)

include(ExternalProject)

find_program(BPF_CLANG_EXE NAMES clang REQUIRED)

# Determine target architecture for BPF compilation
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64")
  set(BPF_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  set(BPF_ARCH arm64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "ppc64le")
  set(BPF_ARCH powerpc)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "mips")
  set(BPF_ARCH mips)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "riscv64")
  set(BPF_ARCH riscv)
else()
  set(BPF_ARCH ${CMAKE_SYSTEM_PROCESSOR})
endif()

# Discover clang system includes so <linux/*.h> resolves cleanly under -target bpf
execute_process(
  COMMAND bash -c "${BPF_CLANG_EXE} -v -E - < /dev/null 2>&1 |
          sed -n '/<...> search starts here:/,/End of search list./{ s| \\(/.*\\)|-idirafter \\1|p }'"
  OUTPUT_VARIABLE CLANG_SYSTEM_INCLUDES_OUTPUT
  RESULT_VARIABLE CLANG_SYSTEM_INCLUDES_RESULT
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(NOT CLANG_SYSTEM_INCLUDES_RESULT EQUAL 0)
  message(FATAL_ERROR "Failed to determine clang system includes")
endif()
separate_arguments(CLANG_SYSTEM_INCLUDES UNIX_COMMAND ${CLANG_SYSTEM_INCLUDES_OUTPUT})

# Build vendored static libbpf and install its headers into build/libbpf
ExternalProject_Add(libbpf
  PREFIX libbpf
  SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../libbpf-bootstrap/libbpf/src
  CONFIGURE_COMMAND ""
  BUILD_COMMAND make
    BUILD_STATIC_ONLY=1
    OBJDIR=${CMAKE_CURRENT_BINARY_DIR}/libbpf/libbpf
    DESTDIR=${CMAKE_CURRENT_BINARY_DIR}/libbpf
    INCLUDEDIR=
    LIBDIR=
    UAPIDIR=
    install install_uapi_headers
  BUILD_IN_SOURCE TRUE
  INSTALL_COMMAND ""
  STEP_TARGETS build
)

set(LIBBPF_INCLUDE_DIR ${CMAKE_CURRENT_BINARY_DIR}/libbpf)

function(add_bpf_object target_name source_file)
  set(src_path ${CMAKE_CURRENT_SOURCE_DIR}/${source_file})
  set(obj_path ${CMAKE_CURRENT_BINARY_DIR}/${target_name}.bpf.o)

  add_custom_command(
    OUTPUT ${obj_path}
    COMMAND ${BPF_CLANG_EXE} -g -O2 -Wall -Wextra -Werror
      -target bpf
      -D__TARGET_ARCH_${BPF_ARCH}
      ${CLANG_SYSTEM_INCLUDES}
      -isystem ${LIBBPF_INCLUDE_DIR}
      -c ${src_path}
      -o ${obj_path}
    COMMAND_EXPAND_LISTS
    VERBATIM
    DEPENDS ${src_path} libbpf-build
    COMMENT "[clang] Building BPF object: ${target_name}.bpf.o"
  )

  add_custom_target(${target_name} ALL DEPENDS ${obj_path})
endfunction()

add_bpf_object(cgroup_tracker cgroup_tracker.bpf.c)
add_bpf_object(dns_sniffer dns_sniffer.bpf.c)
