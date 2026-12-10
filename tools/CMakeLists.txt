find_package(Threads REQUIRED)
find_package(spdlog CONFIG REQUIRED)
find_package(pcre2 CONFIG REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(HYPERSCAN REQUIRED libhs)
find_library(INJECTION_LIB injection)
find_package(LibXml2 REQUIRED)
find_package(antlr4-runtime CONFIG REQUIRED)
find_package(re2 CONFIG REQUIRED)

function(wge_add_tool target_name source_file)
  add_executable(${target_name} ${source_file})
  add_dependencies(${target_name} wge)
  target_compile_options(${target_name} PRIVATE -fno-gnu-unique)
  target_include_directories(${target_name} PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${HYPERSCAN_INCLUDE_DIRS}
  )
  target_link_directories(${target_name} PRIVATE ${HYPERSCAN_LIBRARY_DIRS})
  target_link_libraries(${target_name} PRIVATE
    ${CMAKE_BINARY_DIR}/src/libwge.a
    spdlog::spdlog_header_only
    PCRE2::8BIT
    ${HYPERSCAN_LIBRARIES}
    ${INJECTION_LIB}
    LibXml2::LibXml2
    antlr4_static
    re2::re2
    Threads::Threads
  )
endfunction()

wge_add_tool(wge_gateway wge_gateway/wge_gateway.cc)
wge_add_tool(wge_explain_cli explain_kit/wge_explain_cli.cc)
wge_add_tool(dlp_dbsql_bench dlp_dbsql_eval/dlp_dbsql_bench.cc)
wge_add_tool(crs_joint_eval accuracy_eval/crs_joint_eval.cc)

install(
  TARGETS wge_gateway wge_explain_cli
  RUNTIME DESTINATION bin
)
