add_executable(test_config test_config.c ../src/config.c ../src/str_utils.c)
target_include_directories(test_config PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_config COMMAND test_config)

# Includes config.c directly to reach the per-line parser, since config_load()
# requires a root-owned file that CI cannot create.
add_executable(test_config_line test_config_line.c ../src/str_utils.c)
target_include_directories(test_config_line PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_config_line COMMAND test_config_line)

add_executable(test_rate_limiter test_rate_limiter.c ../src/rate_limiter.c)
target_include_directories(test_rate_limiter PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_rate_limiter ${OPENSSL_LIBRARIES})
add_test(NAME test_rate_limiter COMMAND test_rate_limiter)

add_executable(test_audit_log test_audit_log.c ../src/audit_log.c)
target_include_directories(test_audit_log PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_audit_log pthread ${JSON_C_LIBRARIES} ${OPENSSL_LIBRARIES})
add_test(NAME test_audit_log COMMAND test_audit_log)

add_executable(test_nss_openbastion test_nss_openbastion.c)
target_include_directories(test_nss_openbastion PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_nss_openbastion COMMAND test_nss_openbastion)

# Includes libnss_openbastion.c directly to drive the static cache helpers, so it
# needs the same libs as the module itself (curl/json-c/pthread).
add_executable(test_nss_cache test_nss_cache.c ../src/str_utils.c ../src/ob_jws.c ../src/ob_sign.c)
target_compile_definitions(test_nss_cache PRIVATE _GNU_SOURCE)
target_include_directories(test_nss_cache PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_nss_cache
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_nss_cache COMMAND test_nss_cache)

# Same pattern as test_nss_cache: includes libnss_openbastion.c directly to
# reach the static helper, so it needs the module's own libs.
add_executable(test_nss_config test_nss_config.c ../src/str_utils.c ../src/ob_jws.c ../src/ob_sign.c)
# Same -D_GNU_SOURCE the shipped module is built with (nss/CMakeLists.txt): the
# file cache opens its directories with O_PATH, which glibc only declares under
# _GNU_SOURCE. Including libnss_openbastion.c without it fails to compile.
target_compile_definitions(test_nss_config PRIVATE _GNU_SOURCE)
target_include_directories(test_nss_config PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_nss_config
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_nss_config COMMAND test_nss_config)

# Same include-the-source pattern, with the configuration path redirected to a
# file the suite writes and the trusted uid set to the one running it, so the
# real loader checks ownership and permissions (#404).
add_executable(test_nss_home_prefixes test_nss_home_prefixes.c ../src/str_utils.c ../src/ob_jws.c ../src/ob_sign.c)
target_compile_definitions(test_nss_home_prefixes PRIVATE
    _GNU_SOURCE
    OB_TEST_NSS_CONF="${CMAKE_CURRENT_BINARY_DIR}/nss-home-prefixes.conf"
)
target_include_directories(test_nss_home_prefixes PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_nss_home_prefixes
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_nss_home_prefixes COMMAND test_nss_home_prefixes)

add_executable(test_path_validator test_path_validator.c ../src/config.c ../src/str_utils.c)
target_include_directories(test_path_validator PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_path_validator COMMAND test_path_validator)

add_executable(test_home_dir test_home_dir.c)
target_include_directories(test_home_dir PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_home_dir COMMAND test_home_dir)

add_executable(test_username_validator test_username_validator.c ../src/str_utils.c)
target_include_directories(test_username_validator PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(test_username_validator PRIVATE
    OB_USERNAME_CORPUS="${CMAKE_CURRENT_SOURCE_DIR}/username_corpus.txt")
add_test(NAME test_username_validator COMMAND test_username_validator)

add_executable(test_ob_cert_proto test_ob_cert_proto.c ../src/ob_cert_proto.c)
target_include_directories(test_ob_cert_proto PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_ob_cert_proto COMMAND test_ob_cert_proto)

add_executable(test_ob_client test_ob_client.c ../src/ob_client.c ../src/ob_jws.c ../src/jwt_utils.c ../src/ob_sign.c
    ../src/str_utils.c)
target_include_directories(test_ob_client PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_ob_client
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    ${CMAKE_DL_LIBS}
    pthread
)
add_test(NAME test_ob_client COMMAND test_ob_client)

# The verifier of the portal's signed answers, against tokens signed here.
add_executable(test_ob_jws test_ob_jws.c ../src/ob_jws.c ../src/str_utils.c)
target_include_directories(test_ob_jws PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_compile_definitions(test_ob_jws PRIVATE _GNU_SOURCE)
target_link_libraries(test_ob_jws ${JSON_C_LIBRARIES} ${OPENSSL_LIBRARIES})
add_test(NAME test_ob_jws COMMAND test_ob_jws)

# The client asks for and checks signed answers, against a mock portal on
# 127.0.0.1 (tests/mock_portal.h), with a client built from a parsed
# openbastion.conf. Includes config.c to reach the per-line parser, like
# test_config_line.
add_executable(test_ob_client_signed test_ob_client_signed.c
    ../src/ob_client.c ../src/ob_jws.c ../src/jwt_utils.c ../src/ob_sign.c
    ../src/str_utils.c)
target_compile_definitions(test_ob_client_signed PRIVATE _GNU_SOURCE)
target_include_directories(test_ob_client_signed PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_ob_client_signed
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_ob_client_signed COMMAND test_ob_client_signed)

# Which /pam/authorize failures may fall back to the offline cache: the same
# mock portal, driven per HTTP status and per signature outcome.
add_executable(test_ob_client_status test_ob_client_status.c
    ../src/ob_jws.c ../src/jwt_utils.c ../src/ob_sign.c
    ../src/str_utils.c)
target_compile_definitions(test_ob_client_status PRIVATE _GNU_SOURCE)
target_include_directories(test_ob_client_status PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_ob_client_status
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_ob_client_status COMMAND test_ob_client_status)

# Not a test: the portal's signing side for tests/test_ob_verify_response.sh
# (keys, JWKs, signed answers), through jws_test_util.h like the C tests.
add_executable(jws-sign-fixture jws_sign_fixture.c)
target_include_directories(jws-sign-fixture PRIVATE ${OPENSSL_INCLUDE_DIRS})
target_compile_options(jws-sign-fixture PRIVATE -Wno-unused-function)
target_link_libraries(jws-sign-fixture ${OPENSSL_LIBRARIES})

# Covers the wire format the portal verifies.
add_executable(test_ob_sign test_ob_sign.c ../src/ob_sign.c ../src/str_utils.c)
target_include_directories(test_ob_sign PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${OPENSSL_INCLUDE_DIRS}
)
target_compile_definitions(test_ob_sign PRIVATE _GNU_SOURCE)
target_link_libraries(test_ob_sign ${OPENSSL_LIBRARIES})
add_test(NAME test_ob_sign COMMAND test_ob_sign)

# Includes the .c to reach key_file_rejected(), the same way test_nss_cache.c
# reaches the NSS cache helpers.
add_executable(test_cache_key test_cache_key.c)
target_include_directories(test_cache_key PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_cache_key ${OPENSSL_LIBRARIES})
add_test(NAME test_cache_key COMMAND test_cache_key)
# A fifo that read_key_file() opens blocking would hang rather than fail, so the
# suite must not be allowed to wait forever for it.
set_tests_properties(test_cache_key PROPERTIES TIMEOUT 60)

add_executable(test_auth_cache test_auth_cache.c ../src/auth_cache.c ../src/cache_key.c)
target_include_directories(test_auth_cache PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_auth_cache
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
)
add_test(NAME test_auth_cache COMMAND test_auth_cache)

if(INSTALL_DESKTOP)

add_executable(test_offline_cache test_offline_cache.c ../src/offline_cache.c ../src/str_utils.c ../src/cache_key.c)
target_compile_definitions(test_offline_cache PRIVATE
    _GNU_SOURCE
    $<$<BOOL:${USE_LIBSODIUM}>:HAVE_LIBSODIUM>
)
target_include_directories(test_offline_cache PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
    $<$<BOOL:${USE_LIBSODIUM}>:${SODIUM_INCLUDE_DIRS}>
)
target_link_libraries(test_offline_cache
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    $<$<BOOL:${USE_LIBSODIUM}>:${SODIUM_LIBRARIES}>
)
add_test(NAME test_offline_cache COMMAND test_offline_cache)

add_executable(test_offline_security test_offline_security.c ../src/offline_cache.c ../src/str_utils.c ../src/cache_key.c)
target_compile_definitions(test_offline_security PRIVATE
    _GNU_SOURCE
    $<$<BOOL:${USE_LIBSODIUM}>:HAVE_LIBSODIUM>
)
target_include_directories(test_offline_security PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
    $<$<BOOL:${USE_LIBSODIUM}>:${SODIUM_INCLUDE_DIRS}>
)
target_link_libraries(test_offline_security
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    $<$<BOOL:${USE_LIBSODIUM}>:${SODIUM_LIBRARIES}>
)
add_test(NAME test_offline_security COMMAND test_offline_security)

endif() # INSTALL_DESKTOP

add_executable(test_token_manager test_token_manager.c ../src/jwt_utils.c)
target_compile_definitions(test_token_manager PRIVATE JWT_UTILS_TEST)
target_include_directories(test_token_manager PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_token_manager
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
)
add_test(NAME test_token_manager COMMAND test_token_manager)

add_executable(test_crowdsec test_crowdsec.c ../src/crowdsec.c)
target_compile_definitions(test_crowdsec PRIVATE _GNU_SOURCE)
target_include_directories(test_crowdsec PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_crowdsec
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
)
add_test(NAME test_crowdsec COMMAND test_crowdsec)

# The parser is included by the test (SA_TRUSTED_UID), not linked.
add_executable(test_service_account test_service_account.c ../src/str_utils.c
    ../src/ssh_key_policy.c)
target_include_directories(test_service_account PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIRS})
target_link_libraries(test_service_account ${OPENSSL_LIBRARIES})
add_test(NAME test_service_account COMMAND test_service_account)

add_executable(test_token_manager_io test_token_manager_io.c ../src/token_manager.c ../src/jwt_utils.c)
target_include_directories(test_token_manager_io PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_token_manager_io
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
)
add_test(NAME test_token_manager_io COMMAND test_token_manager_io)

add_executable(test_notify test_notify.c ../src/notify.c ../src/audit_log.c)
target_include_directories(test_notify PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_notify
    pthread
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
)
add_test(NAME test_notify COMMAND test_notify)

# ob-fp-daemon and pam_openbastion must derive the SAME pid from the same
# process tree, from different depths of it; this drives the shared
# implementation over a synthetic /proc.
add_executable(test_sshd_anchor test_sshd_anchor.c ../src/sshd_anchor.c)
target_include_directories(test_sshd_anchor PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME test_sshd_anchor COMMAND test_sshd_anchor)

add_executable(test_ssh_key_policy test_ssh_key_policy.c ../src/ssh_key_policy.c
    ../src/str_utils.c)
target_include_directories(test_ssh_key_policy PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIRS})
target_link_libraries(test_ssh_key_policy ${OPENSSL_LIBRARIES})
add_test(NAME test_ssh_key_policy COMMAND test_ssh_key_policy)

# Includes pam_openbastion.c to install its module data on a real PAM handle,
# then drives pam_sm_acct_mgmt() against the mock portal. The other module
# sources are linked as usual; offline_cache.c joins them when Desktop SSO is
# built in, as ENABLE_DESKTOP_SSO is defined globally.
#
# The mutation job builds the tree once per C mutant. This target recompiles
# the whole PAM module for each of them, against no catalogue entry, so that
# job disables it.
option(BUILD_PAM_ACCT_TEST "Build the PAM account-phase offline-cache test" ON)
if(BUILD_PAM_ACCT_TEST)
set(PAM_ACCT_CACHE_SOURCES
    ../src/ob_client.c ../src/ob_jws.c ../src/ob_sign.c ../src/config.c
    ../src/audit_log.c ../src/rate_limiter.c ../src/token_manager.c
    ../src/jwt_utils.c ../src/notify.c ../src/auth_cache.c ../src/cache_key.c
    ../src/crowdsec.c ../src/service_account.c ../src/ssh_key_policy.c
    ../src/sshd_anchor.c ../src/str_utils.c)
if(INSTALL_DESKTOP)
    list(APPEND PAM_ACCT_CACHE_SOURCES ../src/offline_cache.c)
endif()
add_executable(test_pam_acct_cache test_pam_acct_cache.c ${PAM_ACCT_CACHE_SOURCES})
target_compile_definitions(test_pam_acct_cache PRIVATE _GNU_SOURCE)
target_include_directories(test_pam_acct_cache PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${PAM_INCLUDE_DIR}
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
    $<$<BOOL:${USE_LIBSODIUM}>:${SODIUM_INCLUDE_DIRS}>
)
target_link_libraries(test_pam_acct_cache
    ${PAM_LIBRARY}
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    $<$<BOOL:${USE_LIBSODIUM}>:${SODIUM_LIBRARIES}>
    pthread
)
# A PAM application cannot call pam_set_data(), so the test wraps the module's
# pam_get_data() lookup to hand it the module data it built.
target_link_options(test_pam_acct_cache PRIVATE -Wl,--wrap=pam_get_data)
add_test(NAME test_pam_acct_cache COMMAND test_pam_acct_cache)
set_tests_properties(test_pam_acct_cache PROPERTIES SKIP_RETURN_CODE 77)
endif() # BUILD_PAM_ACCT_TEST

# Integration tests require a running Open Bastion instance; run manually.

# tests/test_ob_pam_runtime.sh calls pam_authenticate() on every auth stack the
# project generates. The other tests/test_ob_*.sh suites only check the TEXT of
# those stacks.
#
# Exits 77 (reported as skipped) when a C compiler, libpam0g-dev or
# pam_start_confdir() is unavailable, so it never turns a build red on a host
# that cannot run it. CI installs libpam0g-dev, so it runs there.
find_program(BASH_EXECUTABLE bash)
if(BASH_EXECUTABLE)
    add_test(NAME test_ob_pam_runtime
             COMMAND ${BASH_EXECUTABLE}
                     "${CMAKE_CURRENT_SOURCE_DIR}/test_ob_pam_runtime.sh")
    set_tests_properties(test_ob_pam_runtime PROPERTIES SKIP_RETURN_CODE 77)
else()
    message(STATUS "bash not found — skipping test_ob_pam_runtime")
endif()

# The shipped binary hard-codes /run/open-bastion/{ssh-fp,ssh-fp.sock}, which a
# test can only reach through a mount namespace -- restricted on Ubuntu 24.04,
# where it would SKIP silently. Same source, same logic, different constants.
add_executable(ob-fp-daemon-testbuild ${CMAKE_SOURCE_DIR}/src/ob-fp-daemon.c
                                    ${CMAKE_SOURCE_DIR}/src/sshd_anchor.c)
target_include_directories(ob-fp-daemon-testbuild PRIVATE ${CMAKE_SOURCE_DIR}/include)
# OB_FP_PRIV_UID is 0 in the shipped binary; here it becomes the uid running
# the suite, so these paths can be exercised without root.
target_compile_definitions(ob-fp-daemon-testbuild PRIVATE
    OB_FP_SPOOL_DIR="${CMAKE_CURRENT_BINARY_DIR}/fp-spool"
    OB_FP_SOCKET="${CMAKE_CURRENT_BINARY_DIR}/fp.sock"
    OB_FP_PRIV_UID_IS_EUID
)
target_compile_options(ob-fp-daemon-testbuild PRIVATE -Wall -Wextra -Werror -D_GNU_SOURCE)

# Same build-tree paths, but WITHOUT OB_FP_PRIV_UID_IS_EUID: the anchor-owner
# check here is the literal "must be root" the shipped binary enforces, so the
# suite can prove that check is actually live.
add_executable(ob-fp-daemon-strictuid ${CMAKE_SOURCE_DIR}/src/ob-fp-daemon.c
                                    ${CMAKE_SOURCE_DIR}/src/sshd_anchor.c)
target_include_directories(ob-fp-daemon-strictuid PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(ob-fp-daemon-strictuid PRIVATE
    OB_FP_SPOOL_DIR="${CMAKE_CURRENT_BINARY_DIR}/fp-spool-strict"
    OB_FP_SOCKET="${CMAKE_CURRENT_BINARY_DIR}/fp-strict.sock"
)
target_compile_options(ob-fp-daemon-strictuid PRIVATE -Wall -Wextra -Werror -D_GNU_SOURCE)

# ob-login-shell (#293), built a second time for tests/test_ob_login_shell.sh.
# The shipped binary hard-codes the recorder and nss_openbastion.conf; this one
# takes both paths from OB_TEST_RECORDER / OB_TEST_NSS_CONF so the suite can
# use a stub recorder in a private directory, and trusts a configuration owned
# by the uid running the suite. Never installed.
add_executable(ob-login-shell-testbuild ${CMAKE_SOURCE_DIR}/src/ob-login-shell.c)
target_include_directories(ob-login-shell-testbuild PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(ob-login-shell-testbuild PRIVATE OB_LOGIN_SHELL_TESTBUILD)
target_compile_options(ob-login-shell-testbuild PRIVATE -Wall -Wextra -Werror -D_GNU_SOURCE)

# Same, but the configuration must be root's, as in the shipped binary: run
# unprivileged, the suite's own file is then refused, which is how it proves
# that check is live.
add_executable(ob-login-shell-strictuid ${CMAKE_SOURCE_DIR}/src/ob-login-shell.c)
target_include_directories(ob-login-shell-strictuid PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(ob-login-shell-strictuid PRIVATE
    OB_LOGIN_SHELL_TESTBUILD
    OB_LOGIN_SHELL_STRICTUID
)
target_compile_options(ob-login-shell-strictuid PRIVATE -Wall -Wextra -Werror -D_GNU_SOURCE)

# force_shell in libnss_openbastion (#293): read from the configuration, and
# applied on every path an entry is served from. Includes the module source,
# like test_nss_cache, with the configuration and cache paths redirected.
add_executable(test_nss_force_shell test_nss_force_shell.c ../src/str_utils.c ../src/ob_jws.c ../src/ob_sign.c)
target_compile_definitions(test_nss_force_shell PRIVATE _GNU_SOURCE)
target_include_directories(test_nss_force_shell PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_nss_force_shell
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_nss_force_shell COMMAND test_nss_force_shell)

# Signed /pam/userinfo answers (#339): only a verified answer is served or
# cached. Same pattern as test_nss_force_shell, against tests/mock_portal.h.
add_executable(test_nss_signed test_nss_signed.c ../src/str_utils.c ../src/ob_jws.c ../src/ob_sign.c)
target_compile_definitions(test_nss_signed PRIVATE _GNU_SOURCE)
target_include_directories(test_nss_signed PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_nss_signed
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_nss_signed COMMAND test_nss_signed)

# The per-uid and per-name cache entries of one user stay together (#493):
# restored by a root lookup by name, refreshed ahead of expiry on request.
# Same pattern as test_nss_signed, against tests/mock_portal.h.
add_executable(test_nss_uid_heal test_nss_uid_heal.c ../src/str_utils.c ../src/ob_jws.c ../src/ob_sign.c)
target_compile_definitions(test_nss_uid_heal PRIVATE _GNU_SOURCE)
target_include_directories(test_nss_uid_heal PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSON_C_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)
target_link_libraries(test_nss_uid_heal
    ${CURL_LIBRARIES}
    ${JSON_C_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
)
add_test(NAME test_nss_uid_heal COMMAND test_nss_uid_heal)

# The one base64 decoder (#480, #481): named cases for both grammars, and the
# two decoders it replaced, copied in, compared with it on generated input.
# SSH_KEY_POLICY_TEST exposes ssh_key_policy.c's blob_b64_decode() to the test.
# tests/test_ob_b64.sh builds the same sources, for the mutation catalogue.
add_executable(test_b64 test_b64.c ../src/str_utils.c ../src/ssh_key_policy.c)
target_compile_definitions(test_b64 PRIVATE SSH_KEY_POLICY_TEST)
target_include_directories(test_b64 PRIVATE
    ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIRS})
target_link_libraries(test_b64 ${OPENSSL_LIBRARIES})
add_test(NAME test_b64 COMMAND test_b64)
