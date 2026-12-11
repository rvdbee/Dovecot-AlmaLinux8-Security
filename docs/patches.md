# Toegepaste patches

_Gegenereerd door `scripts/report/render.py`; niet handmatig bewerken._

Volgorde = volgorde van toepassing (`patches/series`), met `patch -p1 --fuzz=0`. Kolom *Upstream* verwijst naar de publieke commit in github.com/dovecot/core of github.com/dovecot/pigeonhole met hetzelfde onderwerp; *Gelijk* is het percentage gewijzigde regels van de Debian-patch dat letterlijk in die upstream-commit voorkomt (lager = aangepaste backport naar 2.4.1; dat is verwacht en door Debian beoordeeld).

| # | Patch | CVE | Soort | Upstream | Gelijk |
|---|---|---|---|---|---|
| 1 | `debian/0001-lda-Fix-using-USER-environment-if-d-hasn-t-been-spec.patch` | - | bugfix (Debian-stabiele update) | [core:0d490d6453](https://github.com/dovecot/core/commit/0d490d6453b4779bc711f1b998e6d09ae2aab8a8) | 100% |
| 2 | `debian/0002-lda-Default-mail_home-HOME-environment-if-not-using-.patch` | - | bugfix (Debian-stabiele update) | [core:42864e4182](https://github.com/dovecot/core/commit/42864e4182c7bfe2931fdf888f3cb4ba77953dee) | 100% |
| 3 | `debian/bug1104549-gssapi-regression.patch` | - | bugfix (Debian-stabiele update) | - | - |
| 4 | `debian/bug1106784_Fix-LDAP-SASL-auth-support.patch` | - | bugfix (Debian-stabiele update) | - | - |
| 5 | `debian/auth__Use_AUTH_CACHE_KEY_USER_instead_of_per-database.patch` | CVE-2025-30189 | beveiliging | [core:a70ce7d3e2](https://github.com/dovecot/core/commit/a70ce7d3e2f983979e971414c5892c4e30197231) | 100% |
| 6 | `debian/auth__Terminate_properly_auth_oauth2_post_setting_defines.patch` | - | bugfix (Debian-stabiele update) | [core:e546239af5](https://github.com/dovecot/core/commit/e546239af593dfd0722bea9ff169b60006e219f9) | 100% |
| 7 | `debian/lib-sieve_sieve-script_c_sieve_script_create_common_Correctly_handle_errors.patch` | - | bugfix (Debian-stabiele update) | [pigeonhole:2b9a4e85bc](https://github.com/dovecot/pigeonhole/commit/2b9a4e85bc4547fcff84398b2bda00d0ced09fae) | 100% |
| 8 | `debian/bug1121000_dovecot-ldap_Crash_if_iterate_filter_is_set_but_iterate_fields_is_not_set.patch` | - | bugfix (Debian-stabiele update) | [core:576a2f52bf](https://github.com/dovecot/core/commit/576a2f52bff4c13971d9e6d1172857a4f18ddd14) | 100% |
| 9 | `debian/0001-trash-Use-mailbox-event-in-trash_try_mailbox-for-set.patch` | - | bugfix (Debian-stabiele update) | [core:06af539024](https://github.com/dovecot/core/commit/06af53902479572fc96f04b4372fdabb9d01996b) | 94% |
| 10 | `debian/acl-Fix-crash-when-group-ACLs-are-used-but-user-s-ac.patch` | - | bugfix (Debian-stabiele update) | [core:003bf9a695](https://github.com/dovecot/core/commit/003bf9a6959714e0f696f0015c8c712e89962b9b) | 75% |
| 11 | `debian/CVE-2025-59028.patch` | CVE-2025-59028 | beveiliging | [core:56df8acb5f](https://github.com/dovecot/core/commit/56df8acb5f21abaa039f91f1b0839a75719231de) | 100% |
| 12 | `debian/CVE-2025-59031.patch` | CVE-2025-59031 | beveiliging | [core:36a95e7fa6](https://github.com/dovecot/core/commit/36a95e7fa6b913db6c03a15862628b06be66eb3e) | 100% |
| 13 | `debian/CVE-2025-59032.patch` | CVE-2025-59032 | beveiliging | [pigeonhole:efb68fac3a](https://github.com/dovecot/pigeonhole/commit/efb68fac3a9d2d04d38c4ab14dd570cf0c23923c) | 100% |
| 14 | `debian/CVE-2026-24031-27860-1.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:e2d8ef1ee0](https://github.com/dovecot/core/commit/e2d8ef1ee04662e391e06ae76da1e7216c3a1fd3) | 67% |
| 15 | `debian/CVE-2026-24031-27860-2.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:6a8f2daf15](https://github.com/dovecot/core/commit/6a8f2daf15727a36488252efc184dacaa7652cd2) | 100% |
| 16 | `debian/CVE-2026-24031-27860-3.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:34fbd3956d](https://github.com/dovecot/core/commit/34fbd3956db7f0ab1aefccb7750b4ec984681fa8) | 100% |
| 17 | `debian/CVE-2026-24031-27860-4.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:0e1f5abbbb](https://github.com/dovecot/core/commit/0e1f5abbbb27d7f8a485cd1c6a5673be995025a4) | 100% |
| 18 | `debian/CVE-2026-24031-27860-5.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:74a6f1612e](https://github.com/dovecot/core/commit/74a6f1612e7732026e69e8d8489291842df68589) | 100% |
| 19 | `debian/CVE-2026-24031-27860-6.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:25c34e5084](https://github.com/dovecot/core/commit/25c34e50848155786d9a00eef6c310502f94e70f) | 90% |
| 20 | `debian/CVE-2026-24031-27860-7.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | [core:4049b0a8d5](https://github.com/dovecot/core/commit/4049b0a8d5b6ca5c2cbcaadb9b5e81c3cce25044) | 91% |
| 21 | `debian/CVE-2026-24031-27860-8.patch` | CVE-2026-24031, CVE-2026-27860 | beveiliging | - | - |
| 22 | `debian/CVE-2026-27855-1.patch` | CVE-2026-27855 | beveiliging | [core:417299113b](https://github.com/dovecot/core/commit/417299113b88f7b116d8597d347db1ed1b1b4688) | 100% |
| 23 | `debian/CVE-2026-27855-2.patch` | CVE-2026-27855 | beveiliging | [core:5d2384a57f](https://github.com/dovecot/core/commit/5d2384a57f2389ff4b76dee69264fdc88617e5c7) | 100% |
| 24 | `debian/CVE-2026-27855-3.patch` | CVE-2026-27855 | beveiliging | [core:d9141e295e](https://github.com/dovecot/core/commit/d9141e295eb414ce4b1e20973f91c79567f69cc8) | 100% |
| 25 | `debian/CVE-2026-27855-4.patch` | CVE-2026-27855 | beveiliging | [core:8d87c0d3a0](https://github.com/dovecot/core/commit/8d87c0d3a0d1d7c9581dc97015d76b4ef90f7319) | 86% |
| 26 | `debian/CVE-2026-27856-1.patch` | CVE-2026-27856 | beveiliging | [core:1864d48904](https://github.com/dovecot/core/commit/1864d4890499bc2b29fa1b62fe04073dd2bf0c57) | 90% |
| 27 | `debian/CVE-2026-27856-2.patch` | CVE-2026-27856 | beveiliging | [core:b3fb5b342a](https://github.com/dovecot/core/commit/b3fb5b342ad04dba1239a043206beda2bf14be9d) | 93% |
| 28 | `debian/CVE-2026-27856-3.patch` | CVE-2026-27856 | beveiliging | [core:8a0cde2a22](https://github.com/dovecot/core/commit/8a0cde2a22d872853166f2d383b350aa4ca4974a) | 67% |
| 29 | `debian/CVE-2026-27857-1.patch` | CVE-2026-27857 | beveiliging | [pigeonhole:5701db0445](https://github.com/dovecot/pigeonhole/commit/5701db04455ee4d8e927d0b225634780a9b656b4) | 75% |
| 30 | `debian/CVE-2026-27857-2.patch` | CVE-2026-27857 | beveiliging | [core:825bc297f8](https://github.com/dovecot/core/commit/825bc297f87b856992aa14beac596ec838248210) | 100% |
| 31 | `debian/CVE-2026-27857-3.patch` | CVE-2026-27857 | beveiliging | [core:d0f67b5291](https://github.com/dovecot/core/commit/d0f67b52914565a35f3817335ab9633cb291513c) | 100% |
| 32 | `debian/CVE-2026-27857-4.patch` | CVE-2026-27857 | beveiliging | [core:af1fb4da5c](https://github.com/dovecot/core/commit/af1fb4da5c1c5c458dc1d54dee3aefde6d3aa835) | 100% |
| 33 | `debian/CVE-2026-27857-5.patch` | CVE-2026-27857 | beveiliging | [core:3435e0d44c](https://github.com/dovecot/core/commit/3435e0d44c131eb1046a84fd83798f1e101b725e) | 100% |
| 34 | `debian/CVE-2026-27858.patch` | CVE-2026-27858 | beveiliging | [pigeonhole:54f645225a](https://github.com/dovecot/pigeonhole/commit/54f645225a8a7911d7e16e9d50f170d217b0be95) | 83% |
| 35 | `debian/CVE-2026-27859.patch` | CVE-2026-27859 | beveiliging | [core:6dcf39ca18](https://github.com/dovecot/core/commit/6dcf39ca18993f3e84b93b5ea13048bded00f981) | 100% |
| 36 | `debian/CVE-2026-27851.patch` | CVE-2026-27851 | beveiliging | [core:d75c04e8cc](https://github.com/dovecot/core/commit/d75c04e8ccbeb70d66d05938665fe145175ac1b5) | 83% |
| 37 | `debian/CVE-2026-40016.patch` | CVE-2026-40016 | beveiliging | [pigeonhole:5b0ed9d103](https://github.com/dovecot/pigeonhole/commit/5b0ed9d1034c023d3daf218b6b8656f0cdd383dc) | 94% |
| 38 | `debian/CVE-2026-33603.patch` | CVE-2026-33603 | beveiliging | [core:c1c53885bd](https://github.com/dovecot/core/commit/c1c53885bda550632b944dd305013cd010e0e058) | 100% |
| 39 | `debian/CVE-2026-40020-1.patch` | CVE-2026-40020 | beveiliging | [core:b7daa4104f](https://github.com/dovecot/core/commit/b7daa4104ff064c1fb549540cc9d96c2d9e2509c) | 94% |
| 40 | `debian/CVE-2026-40020-2.patch` | CVE-2026-40020 | beveiliging | [core:20b48c3db5](https://github.com/dovecot/core/commit/20b48c3db5fed7ccaa8e0a4c10ca54f6dc36a63d) | 100% |
| 41 | `debian/CVE-2026-40020-3.patch` | CVE-2026-40020 | beveiliging | [core:1cf6ad1a11](https://github.com/dovecot/core/commit/1cf6ad1a119e5dace816e401e73ba6cc11d1472e) | 100% |
| 42 | `debian/CVE-2026-42006.patch` | CVE-2026-42006 | beveiliging | [core:da1438c76b](https://github.com/dovecot/core/commit/da1438c76b797f055d4ad7f0eaa17e5e29ca31ee) | 97% |
| 43 | `debian/lib-mail-istream-header-filter-Fix-potential-assert-.patch` | - | bugfix (Debian-stabiele update) | [core:3ff6022baa](https://github.com/dovecot/core/commit/3ff6022baa757583faf579251fc4033f373d4244) | 92% |
| 44 | `debian/0001-imap-Restrict-COMPRESS-to-DEFLATE-only.patch` | CVE-2026-52687 | beveiliging | [core:65293cc0a6](https://github.com/dovecot/core/commit/65293cc0a6bc74f730b9ff036ec1e6456e671f88) | 100% |
| 45 | `debian/0002-doveadm-compress-connect-Don-t-hang-when-server-reje.patch` | CVE-2026-52687 | beveiliging | [core:e58c15ba14](https://github.com/dovecot/core/commit/e58c15ba1486a055462f7a2853a4b6a954e0eafa) | 100% |
| 46 | `debian/0003-doveadm-compress-Delay-failing-if-used-COMPRESS-algo.patch` | CVE-2026-52687 | beveiliging | [core:b020b257c4](https://github.com/dovecot/core/commit/b020b257c45d48c623db54909df4d3ae9b0975a1) | 100% |
| 47 | `debian/0001-lib-storage-Allow-NULL-path-in-mailbox_list_mkdir_ro.patch` | CVE-2026-52681 | beveiliging | [core:8d52bc7d03](https://github.com/dovecot/core/commit/8d52bc7d037cda5f27fe996511a5367752095812) | 100% |
| 48 | `debian/0002-lib-storage-Simplify-mailbox_mkdir-using-mailbox_lis.patch` | CVE-2026-52681 | beveiliging | [core:0ea42d6620](https://github.com/dovecot/core/commit/0ea42d6620746132c10f7a6ce4262dbbccf12751) | 100% |
| 49 | `debian/0001-lib-sieve-sieve-storage-Add-is_personal-bit.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:d82c2e624e](https://github.com/dovecot/pigeonhole/commit/d82c2e624e4a9c364a6fa58fad0938ae5578660c) | 100% |
| 50 | `debian/0001-lib-sieve-sieve-storage-Fix-panic-caused-by-flawed-d.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:4d0cbfe626](https://github.com/dovecot/pigeonhole/commit/4d0cbfe6260d567ebc34a747c29bb4e140124d93) | 100% |
| 51 | `debian/0001-lib-sieve-Add-per-user-sieve-rusage-file-for-cumulat.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:d6ba245e6e](https://github.com/dovecot/pigeonhole/commit/d6ba245e6ea6b062cd29f90cd4400e1865c711bc) | 100% |
| 52 | `debian/0002-lib-sieve-Drop-binary-header-resource-usage-tracking.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:a6e8a540d5](https://github.com/dovecot/pigeonhole/commit/a6e8a540d5dfbd74c8397861a4df0224c857c83f) | 100% |
| 53 | `debian/0003-lib-sieve-Rename-on-disk-header-rusage-fields-to-unu.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:62c759f78a](https://github.com/dovecot/pigeonhole/commit/62c759f78aa305c7aac7ea4733ea3c21a4059865) | 100% |
| 54 | `debian/0004-lib-sieve-Switch-sieve_max_cpu_time-enforcement-to-t.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:d40ae7f5f5](https://github.com/dovecot/pigeonhole/commit/d40ae7f5f55262bf8d210400da8a48523eb87ceb) | 100% |
| 55 | `debian/0005-lib-sieve-file-storage-Remove-orphan-compiled-binari.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:9b53f67782](https://github.com/dovecot/pigeonhole/commit/9b53f677825589c0334365aa0d165abf90175648) | 100% |
| 56 | `debian/0006-lib-sieve-Log-a-warning-when-cumulative-CPU-exceeds-.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:3f62d49c50](https://github.com/dovecot/pigeonhole/commit/3f62d49c50f182e467972ccecdd340ec178f8dba) | 100% |
| 57 | `debian/0007-lib-sieve-Log-an-info-line-when-opening-a-CPU-disabl.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:64b37c8437](https://github.com/dovecot/pigeonhole/commit/64b37c84373690d65e28fb5f45453612c260e4c8) | 100% |
| 58 | `debian/0008-lib-sieve-Reduce-CPU-limit-check-interval-in-contain.patch` | CVE-2026-52681 | beveiliging | [pigeonhole:f65a341b02](https://github.com/dovecot/pigeonhole/commit/f65a341b027442d4448da039b8c623dcb69c37aa) | 100% |
| 59 | `debian/0001-imap-login-Add-comments-to-internal-ID-command-param.patch` | CVE-2026-42391 | beveiliging | [core:277e5c880a](https://github.com/dovecot/core/commit/277e5c880a7f6a7741e717036570812910fff7b7) | 90% |
| 60 | `debian/0001-imap-login-Fix-excessive-memory-growth-with-pre-logi.patch` | CVE-2026-42391 | beveiliging | [core:78518c10c7](https://github.com/dovecot/core/commit/78518c10c7aa1236c1ed1ebb2d558ce24e6bc122) | 100% |
| 61 | `debian/0001-lib-lda-mail-deliver-Autocreate-delivery-mailbox-via.patch` | CVE-2026-40204 | beveiliging | [core:7f2fbf017c](https://github.com/dovecot/core/commit/7f2fbf017c479af0363aa35b2cd2dca4b92e16d2) | 96% |
| 62 | `debian/0002-lib-storage-Remove-MAILBOX_FLAG_AUTO_CREATE-and-MAIL.patch` | CVE-2026-40204 | beveiliging | [core:fbf82497a2](https://github.com/dovecot/core/commit/fbf82497a2a7423825c5b6066559b8870ec9fa2a) | 78% |
| 63 | `debian/0001-lib-sieve-actions-Split-mailbox-creation-into-sieve_.patch` | CVE-2026-40204 | beveiliging | [pigeonhole:f0dfa83a01](https://github.com/dovecot/pigeonhole/commit/f0dfa83a01194126d9a7688bcf30e730d5873b63) | 100% |
| 64 | `debian/0002-lib-sieve-actions-Create-fileinto-mailbox-without-th.patch` | CVE-2026-40204 | beveiliging | [pigeonhole:c211355da2](https://github.com/dovecot/pigeonhole/commit/c211355da2ecdd2d858204468b12bd5667a44e30) | 100% |
| 65 | `debian/0001-lib-i_close_fd-Document-that-it-preserves-errno.patch` | CVE-2026-42394 | beveiliging | [core:3b3e091eff](https://github.com/dovecot/core/commit/3b3e091effb83e0810ca55123bb5ebbe8ccbd7f5) | 67% |
| 66 | `debian/0002-lib-path-util-Add-t_openat_safe-for-jailed-openat-re.patch` | CVE-2026-42394 | beveiliging | [core:70473a5e60](https://github.com/dovecot/core/commit/70473a5e603863f7e862e939f4e5daea54cd4e45) | 100% |
| 67 | `debian/0003-lib-Add-t_openat_safe_dir.patch` | CVE-2026-42394 | beveiliging | [core:2af14ac44f](https://github.com/dovecot/core/commit/2af14ac44f31978b0fdea83b46c9154a3773f838) | 100% |
| 68 | `debian/0004-acl-dovecot-acl-list-is-never-supposed-to-be-a-symli.patch` | CVE-2026-42394 | beveiliging | [core:9e0abbe2ee](https://github.com/dovecot/core/commit/9e0abbe2ee3bd93a3f8d6cdfdc11f16b6fe4a49d) | 67% |
| 69 | `debian/0005-lib-Add-comments-about-memory-allocations-and-string.patch` | CVE-2026-42394 | beveiliging | [core:84b3bb7957](https://github.com/dovecot/core/commit/84b3bb795768cd76d2af9bc5fc749bc87192da68) | 94% |
| 70 | `debian/0001-lib-sieve-storage-file-Refuse-symlinks-escaping-pers.patch` | CVE-2026-42394 | beveiliging | [pigeonhole:11599c2451](https://github.com/dovecot/pigeonhole/commit/11599c24512eca1605f05c07f6d4ed967f5859e7) | 100% |
| 71 | `debian/0002-lib-sieve-storage-file-Validate-script-stat-path-thr.patch` | CVE-2026-42394 | beveiliging | [pigeonhole:34edf6f494](https://github.com/dovecot/pigeonhole/commit/34edf6f49441be91b389050ac38943e17c12c2c8) | 100% |
| 72 | `debian/0004-lib-compression-test-Add-zero-len-frame-test-for-all.patch` | CVE-2026-73209 | beveiliging | [core:d0559b33ad](https://github.com/dovecot/core/commit/d0559b33adf1470547b6ee6ea7a82903296c5f69) | 100% |
| 73 | `debian/0003-lib-compression-istream-zstd-Guard-against-no-progre.patch` | CVE-2026-73209 | beveiliging | [core:1567b9f98d](https://github.com/dovecot/core/commit/1567b9f98db64d9a90c24925f19b48cfd59a0f1b) | 100% |
| 74 | `debian/0001-lib-compression-istream-lz4-Ensure-uncompressed-chun.patch` | CVE-2026-73209 | beveiliging | [core:86aba25a11](https://github.com/dovecot/core/commit/86aba25a1159f7ff11480feec287647be78054d1) | 100% |
| 75 | `debian/0001-lib-compression-istream-lz4-Try-again-if-no-data-was.patch` | CVE-2026-73209 | beveiliging | [core:f269b3d305](https://github.com/dovecot/core/commit/f269b3d3051044aec31cef888fcf4c9ddd21c227) | 100% |
| 76 | `debian/0001-lib-compression-Don-t-calculate-crc32-if-using-zlib-.patch` | CVE-2026-73209 | beveiliging | [core:cac140a9e4](https://github.com/dovecot/core/commit/cac140a9e4e12485bde4348b8a8c94a7a96a6e5e) | 100% |
| 77 | `debian/0001-lib-compression-istream-zlib-Use-container_of-macro.patch` | CVE-2026-73209 | beveiliging | [core:09df3b5b8b](https://github.com/dovecot/core/commit/09df3b5b8b970439ab6b1b617b344a21cb2c07fe) | 83% |
| 78 | `debian/0001-global-Fix-spelling.patch` | CVE-2026-73209 | beveiliging | - | - |
| 79 | `debian/0001-lib-compression-wrap-_read-in-for-loop-reindent-only.patch` | CVE-2026-73209 | beveiliging | [core:e9eb239339](https://github.com/dovecot/core/commit/e9eb23933949f8cbdd13282071169dc89876c139) | 99% |
| 80 | `debian/0002-lib-compression-Iterate-instead-of-recursing-on-zero.patch` | CVE-2026-73209 | beveiliging | [core:f740e63144](https://github.com/dovecot/core/commit/f740e63144970ee36d3ca6d38e52b81d405c6f67) | 100% |
| 81 | `debian/0001-lib-sql-sql-api-Implement-async-calls-for-drivers-th.patch` | CVE-2026-40018 | beveiliging | [core:a78c015eae](https://github.com/dovecot/core/commit/a78c015eae67a891a0c14b5434dd1f99838ae4cc) | 100% |
| 82 | `debian/0001-lib-sql-Add-sql_result_new_error-helper.patch` | CVE-2026-40018 | beveiliging | [core:7aa8c147eb](https://github.com/dovecot/core/commit/7aa8c147eb15009b56c85a00c33c2c0b972c1398) | 97% |
| 83 | `debian/0002-lib-sql-Extract-sql_query_callback_delayed-helper.patch` | CVE-2026-40018 | beveiliging | [core:4190313f6c](https://github.com/dovecot/core/commit/4190313f6c4945377341017abc50e5239464627c) | 96% |
| 84 | `debian/0003-lib-sql-Add-sql_commit_schedule_delayed-helper.patch` | CVE-2026-40018 | beveiliging | [core:710765b420](https://github.com/dovecot/core/commit/710765b420277a6abd7ce9276f7520dcbdf91567) | 100% |
| 85 | `debian/0004-lib-var-expand-Change-escape-func-signature-to-retur.patch` | CVE-2026-40018 | beveiliging | [core:cf4543ce91](https://github.com/dovecot/core/commit/cf4543ce91058e81daf02b5c3cf8984cc98785b3) | 94% |
| 86 | `debian/0001-lib-sql-driver-sqlite-Use-sqlite3_snprintf-to-quote-.patch` | CVE-2026-40018 | beveiliging | [core:ff926d0c92](https://github.com/dovecot/core/commit/ff926d0c9288f343d18a3c9ec20cf1e252d52286) | 100% |
| 87 | `debian/0001-lib-sql-Use-strchr-based-while-loop-to-fill-template.patch` | CVE-2026-40018 | beveiliging | [core:98282f1a02](https://github.com/dovecot/core/commit/98282f1a02d29d6fdd0b3db63ae398d0162fe7bd) | 100% |
| 88 | `debian/0005-lib-sql-Make-escape_string-return-int-with-error_r-f.patch` | CVE-2026-40018 | beveiliging | [core:c1a03b211f](https://github.com/dovecot/core/commit/c1a03b211f368d6463eaf9527da9058b0fdc44b5) | 100% |
| 89 | `debian/0006-auth-passdb_sql-connect-before-expanding-query-varia.patch` | CVE-2026-40018 | beveiliging | [core:ec4cbb7831](https://github.com/dovecot/core/commit/ec4cbb78314dc46e77a2abab205969d80708d5f2) | 100% |
| 90 | `debian/0007-lib-sql-Run-sql-statement-queries-in-their-own-data-.patch` | CVE-2026-40018 | beveiliging | [core:d3a4d4fc2d](https://github.com/dovecot/core/commit/d3a4d4fc2d2c84403df6eea0da1c4b7bd1d887da) | 100% |
| 91 | `debian/0001-auth-db-oauth2-Reduce-nesting-in-token_in_scope-via-.patch` | CVE-2026-40205, CVE-2026-73208 | beveiliging | [core:4aa93054b6](https://github.com/dovecot/core/commit/4aa93054b6c9e4d0503e1cb78be36b389d2af98c) | 100% |
| 92 | `debian/0002-auth-db-oauth2-Fix-scope-check-to-require-all-config.patch` | CVE-2026-40205, CVE-2026-73208 | beveiliging | [core:8518e3f621](https://github.com/dovecot/core/commit/8518e3f62183b462bef645977b48af32e6701f6f) | 100% |
| 93 | `debian/0003-auth-db-oauth2-Add-oauth2_audience-setting-deprecate.patch` | CVE-2026-40205, CVE-2026-73208 | beveiliging | [core:91b7a86a20](https://github.com/dovecot/core/commit/91b7a86a20f805301e8ea15715b246040c4d8cd9) | 100% |
| 94 | `debian/0001-lib-mail-ostream-dot-Optimize-stream-writing.patch` | CVE-2026-33604 | beveiliging | [core:e94a6c3cb9](https://github.com/dovecot/core/commit/e94a6c3cb984f9d1e5fe51714ea5015205d79fd1) | 100% |
| 95 | `debian/0001-lib-mail-o_stream_dot_sendv-Use-I_MIN.patch` | CVE-2026-33604 | beveiliging | [core:eeeba5dee9](https://github.com/dovecot/core/commit/eeeba5dee9c3fab3be595178de6c1352677e8489) | 67% |
| 96 | `debian/0002-lib-mail-o_stream_dot_sendv-Fix-boundary-off-by-one.patch` | CVE-2026-33604 | beveiliging | [core:02dfc4c970](https://github.com/dovecot/core/commit/02dfc4c970d7b5b6093ec0551aae727ddc8c1453) | 95% |
| 97 | `debian/0003-lib-mail-o_stream_dot_sendv-Use-enumeration-to-defin.patch` | CVE-2026-33604 | beveiliging | [core:1da3e4dc88](https://github.com/dovecot/core/commit/1da3e4dc88388bb818bcb73610489249e2458353) | 100% |
| 98 | `debian/0001-lib-test-Add-test_assert_memcmp.patch` | CVE-2026-33604 | beveiliging | [core:4677492d03](https://github.com/dovecot/core/commit/4677492d038f5187363790b5a93bd5fccc989a98) | 100% |
| 99 | `debian/0001-lib-test-Require-both-lengths-in-test_assert_memcmp.patch` | CVE-2026-33604 | beveiliging | [core:8f04979a7e](https://github.com/dovecot/core/commit/8f04979a7e72d3b3e04f3a93bd8088f5e2332dd9) | 100% |
| 100 | `debian/0004-lib-mail-o_stream_dot_sendv-Do-not-send-unguarded-.-.patch` | CVE-2026-33604 | beveiliging | [core:6e7860f07e](https://github.com/dovecot/core/commit/6e7860f07e11441d2a2e1c00f5f043d0a565b262) | 100% |
| 101 | `debian/0001-lib-imap-imap-match-Fix-excessive-CPU-usage-caused-b.patch` | CVE-2026-33607 | beveiliging | [core:2684624bb6](https://github.com/dovecot/core/commit/2684624bb68ebbd440dab4d64d0b8be9ef5ea5aa) | 48% |
| 102 | `debian/0001-lib-mail-Reset-charset-translation-buffer-between-MI.patch` | CVE-2026-27852 | beveiliging | [core:035fbfa155](https://github.com/dovecot/core/commit/035fbfa155288ac037965e0e4700eb198ccbf39a) | 98% |
| 103 | `debian/0002-imap-Stream-BODYSTRUCTURE-to-client-without-ostream-.patch` | CVE-2026-27852 | beveiliging | [core:4380d7c529](https://github.com/dovecot/core/commit/4380d7c5293760c0473566a227c63f3f91304f90) | 97% |
| 104 | `debian/0003-imap-Stream-ENVELOPE-to-client-without-ostream-memor.patch` | CVE-2026-27852 | beveiliging | [core:8f0089e5a8](https://github.com/dovecot/core/commit/8f0089e5a811d7ee46eff17e2a46de7e004a74f4) | 97% |
| 105 | `debian/0004-lib-mail-message-parser-from-parts-Enforce-50-MB-all.patch` | CVE-2026-27852 | beveiliging | [core:ec0294808e](https://github.com/dovecot/core/commit/ec0294808ea6443690044132c5f309ed0272cc06) | 91% |
| 106 | `debian/0005-lib-mail-Add-count-field-to-struct-message_address_l.patch` | CVE-2026-27852 | beveiliging | [core:977de721d6](https://github.com/dovecot/core/commit/977de721d6fcac09ab254958253856abcc0393c1) | 75% |
| 107 | `debian/0006-lib-storage-mbox-Explicitly-disable-the-header-block.patch` | CVE-2026-27852 | beveiliging | [core:f27b7ae04f](https://github.com/dovecot/core/commit/f27b7ae04f88f662c5f2bdd256ee9bef86d4c937) | 80% |
| 108 | `debian/0007-lib-mail-istream-header-filter-Use-container_of-for-.patch` | CVE-2026-27852 | beveiliging | [core:00daee1af1](https://github.com/dovecot/core/commit/00daee1af18d929b3fcd14aa52840e38fe929711) | 75% |
| 109 | `debian/0008-lib-mail-Make-istream-header-filter-s-per-header-siz.patch` | CVE-2026-27852 | beveiliging | [core:41c4a77d28](https://github.com/dovecot/core/commit/41c4a77d2830a70616273962c720b7e2a9041efa) | 100% |
| 110 | `debian/0009-lib-storage-Cap-per-header-size-in-index_mail_get_he.patch` | CVE-2026-27852 | beveiliging | [core:a81dd72a88](https://github.com/dovecot/core/commit/a81dd72a884a4f3e6b2859e9dd4fbada8c3900fe) | 83% |
| 111 | `debian/0010-lib-mail-Clamp-hdr-value-cumulatively-against-header.patch` | CVE-2026-27852 | beveiliging | [core:84e6d207c8](https://github.com/dovecot/core/commit/84e6d207c83e9c1ed1d533d591475d9da2d6b55b) | 97% |
| 112 | `debian/0011-lib-mail-Introduce-struct-message_part_data_limits-a.patch` | CVE-2026-27852 | beveiliging | [core:4b7e869b4b](https://github.com/dovecot/core/commit/4b7e869b4b8fb70e0c32e4106aebc31a07b9f75b) | 98% |
| 113 | `debian/0012-lib-mail-Limit-total-address-count-per-message-to-10.patch` | CVE-2026-27852 | beveiliging | [core:c853685f82](https://github.com/dovecot/core/commit/c853685f820157046136bd027861cb2a21c13fbc) | 92% |
| 114 | `debian/0013-lib-mail-Limit-total-Content-Language-tag-count-per-.patch` | CVE-2026-27852 | beveiliging | [core:32010a7067](https://github.com/dovecot/core/commit/32010a7067a7970d302981c888f1e10904184499) | 95% |
| 115 | `debian/0014-lib-mail-Limit-total-MIME-parameter-count-per-messag.patch` | CVE-2026-27852 | beveiliging | [core:1fa4c5a3fe](https://github.com/dovecot/core/commit/1fa4c5a3fe21ca1994e54022050d23e260416c3c) | 96% |
| 116 | `debian/0001-lib-storage-thread-Avoid-excessive-data-stack-growth.patch` | CVE-2026-40014 | beveiliging | [core:113eac6cbb](https://github.com/dovecot/core/commit/113eac6cbbae1bf292e7dd1826eede3f929fe6c9) | 95% |
| 117 | `debian/0002-lib-storage-thread-Limit-References-header-msgid-cou.patch` | CVE-2026-40014 | beveiliging | [core:ad92d71632](https://github.com/dovecot/core/commit/ad92d716328c646e4dcd4dd2aaa14bc3e422eb8d) | 88% |
| 118 | `debian/0003-lib-storage-thread-Limit-ancestor-chain-traversal-de.patch` | CVE-2026-40014 | beveiliging | [core:f4e7474bdb](https://github.com/dovecot/core/commit/f4e7474bdb5e7557ea3d985f9f27ef8d7f91ad68) | 97% |
| 119 | `debian/0001-lib-sieve-sieve-binary-code-Fix-single-byte-oob-stac.patch` | CVE-2026-40013 | beveiliging | [pigeonhole:ebbf9fe427](https://github.com/dovecot/pigeonhole/commit/ebbf9fe427aa4f3c543abd4ef80564ff173856bc) | 100% |
| 120 | `debian/0001-lib-managesieve-managesieve-parser-Fix-handling-of-l.patch` | CVE-2026-33605 | beveiliging | [pigeonhole:14c28ca9c4](https://github.com/dovecot/pigeonhole/commit/14c28ca9c4aab11b1074c629bb744c4741434148) | 100% |
| 121 | `debian/0002-managesieve-login-client_skip_line-Discard-data-when.patch` | CVE-2026-33605 | beveiliging | [pigeonhole:77bf1049ab](https://github.com/dovecot/pigeonhole/commit/77bf1049ab8652b125e02ed00a15e1dd2e1feb98) | 100% |
| 122 | `debian/0001-imap-hibernate-Fix-out-of-bounds-read-when-parsing-D.patch` | CVE-2026-40015 | beveiliging | [core:caeee3d1d2](https://github.com/dovecot/core/commit/caeee3d1d2b725963555fe63ea8200292cad1058) | 86% |
| 123 | `debian/0002-imap-hibernate-Use-imap-parser-API-for-parsing-DONE-.patch` | CVE-2026-40015 | beveiliging | [core:09f7a34a6a](https://github.com/dovecot/core/commit/09f7a34a6a9888d1325524ff8095d0a7793c075f) | 99% |
| 124 | `debian/0001-lib-Add-XXH64-hash-implementation.patch` | CVE-2026-40017 | beveiliging | [core:d3e1c7fb58](https://github.com/dovecot/core/commit/d3e1c7fb5845f68d84aa04d941b8116048b06195) | 99% |
| 125 | `debian/0001-lib-xxh64-fix-byte-ordering-bug-on-big-endian-system.patch` | CVE-2026-40017 | beveiliging | - | - |
| 126 | `debian/0002-lib-Replace-str_hash-strcase_hash-with-xxh64.patch` | CVE-2026-40017 | beveiliging | [core:15689cf2cd](https://github.com/dovecot/core/commit/15689cf2cd9f078cb52187568fe7086ecf0a00b2) | 96% |
| 127 | `debian/0003-lib-Add-str_stable_hash.patch` | CVE-2026-40017 | beveiliging | [core:a028002fcf](https://github.com/dovecot/core/commit/a028002fcf7d3571e043206229950fed5245b4fe) | 86% |
| 128 | `debian/0004-lib-Key-str_hash-strcase_hash-with-a-random-seed-to-.patch` | CVE-2026-40017 | beveiliging | [core:886c06d1c4](https://github.com/dovecot/core/commit/886c06d1c46eb162af29c3d4653df91c4da3ee8d) | 95% |
| 129 | `debian/0005-lib-index-mail-index-strmap-Fix-OOB-read-from-trunca.patch` | CVE-2026-40017 | beveiliging | [core:8d4ff69d4a](https://github.com/dovecot/core/commit/8d4ff69d4a40d1073946823cd0f7c1d937f51aee) | 75% |
| 130 | `debian/0006-lib-index-Rename-crc32-variables-parameters-to-hash-.patch` | CVE-2026-40017 | beveiliging | [core:ec847941fd](https://github.com/dovecot/core/commit/ec847941fd1d958b03d5578060abd294b1dc3cf8) | 99% |
| 131 | `debian/0007-lib-index-Add-keyed-xxh64-strmap-format-v2-gated-by-.patch` | CVE-2026-40017 | beveiliging | [core:fed5164930](https://github.com/dovecot/core/commit/fed5164930daf472fbb759096037efd5e7ee8468) | 99% |
| 132 | `debian/0008-doveadm-Fix-ubsan-unsigned-integer-overflow-error.patch` | CVE-2026-40017 | beveiliging | [core:03bd8a3d2c](https://github.com/dovecot/core/commit/03bd8a3d2c2783ab3bb6ab79eab9a2fc3609a6a6) | 80% |
| 133 | `debian/0009-config-Assume-dovecot_config_version-0.0.0-is-the-sa.patch` | CVE-2026-40017 | beveiliging | [core:3612c5ed51](https://github.com/dovecot/core/commit/3612c5ed51acb43c8142713c64cad6cc4234d4d6) | 96% |
| 134 | `debian/0010-lib-master-Move-config_version_find-from-src-config-.patch` | CVE-2026-40017 | beveiliging | [core:1a02e74b03](https://github.com/dovecot/core/commit/1a02e74b03cbd298ca4d863735650cc13304513b) | 100% |
| 135 | `debian/0011-lib-lib-master-Move-version_-to-lib-version.-ch.patch` | CVE-2026-40017 | beveiliging | [core:4d886f42e4](https://github.com/dovecot/core/commit/4d886f42e4524ed4df27042e33546512f3fe20cf) | 99% |
| 136 | `debian/0012-config-doveconf-dF-Add-dovecot_storage_version.patch` | CVE-2026-40017 | beveiliging | [core:8fedf38664](https://github.com/dovecot/core/commit/8fedf386644e979f731854e53aa2e26d599776a5) | 100% |
| 137 | `debian/0001-lib-sieve-util-edit-mail-Fix-writing-to-freed-memory.patch` | CVE-2026-42007 | beveiliging | [pigeonhole:69bac9cd6d](https://github.com/dovecot/pigeonhole/commit/69bac9cd6d4ac09100ee50c98052be1437f1da29) | 100% |
| 138 | `debian/0002-lib-sieve-util-test-edit-mail-Adjust-to-changes-in-d.patch` | CVE-2026-42007 | beveiliging | [pigeonhole:cd9870e7f8](https://github.com/dovecot/pigeonhole/commit/cd9870e7f87e9d91e9d05b402da653df845b4f8f) | 100% |
| 139 | `debian/0003-lib-sieve-edit_mail_headers_parse-Fix-info-leak-via-.patch` | CVE-2026-42007 | beveiliging | [pigeonhole:a44ba38161](https://github.com/dovecot/pigeonhole/commit/a44ba381619a06416ce3f34eae9765de46ece5d9) | 85% |
| 140 | `debian/0001-login-common-client-common-Add-client_disconnect-vfu.patch` | CVE-2026-33263 | beveiliging | [core:eff88f8682](https://github.com/dovecot/core/commit/eff88f8682aa47791efb7a0ad3c2653d7cdeab38) | 100% |
| 141 | `debian/0002-submission-login-client-Fix-panic-occurring-at-mail_.patch` | CVE-2026-33263 | beveiliging | [core:ff8d8059d7](https://github.com/dovecot/core/commit/ff8d8059d7ba85375c6dc723fc1b7743114fbba4) | 100% |
| 142 | `debian/0003-lib-smtp-smtp-server-Expose-smtp_server_connection_r.patch` | CVE-2026-33263 | beveiliging | [core:3e1959d682](https://github.com/dovecot/core/commit/3e1959d6820207393c7059944333102d4897ef83) | 100% |
| 143 | `debian/0004-submission-login-client-authenticate-Reply-421-4.7.0.patch` | CVE-2026-33263 | beveiliging | [core:d4e13a3773](https://github.com/dovecot/core/commit/d4e13a3773db97a1ce6f4545d43c64ef0780672c) | 100% |
| 144 | `debian/0001-commin-Rename-LOGIN_PROXY_FAILURE_TYPE_AUTH-to-LOGIN.patch` | CVE-2026-33263 | beveiliging | [core:4d016e9688](https://github.com/dovecot/core/commit/4d016e968857437ca1a6aa804c473e06079539f2) | 100% |
| 145 | `debian/0001-managesieve-login-Adjust-to-core-s-login_proxy_failu.patch` | CVE-2026-33263 | beveiliging | - | - |
| 146 | `debian/0001-login-common-login-Add-proxy_dest_connection_limit-e.patch` | CVE-2026-33263 | beveiliging | [core:db0835c84b](https://github.com/dovecot/core/commit/db0835c84bf754a260ce0d3dca1d69eb90f87518) | 100% |
| 147 | `debian/0005-submission-login-submission-proxy-Recognize-421-4.7..patch` | CVE-2026-33263 | beveiliging | [core:a16f235aaf](https://github.com/dovecot/core/commit/a16f235aafb557eab10a653c4689d43e51fedcac) | 94% |
| 148 | `debian/0001-managesieve-login-Support-LOGIN_PROXY_FAILURE_TYPE_A.patch` | CVE-2026-33263 | beveiliging | - | - |
| 149 | `debian/0001-login-Add-LOGIN_PROXY_FAILURE_TYPE_AUTH_NOT_REPLIED.patch` | CVE-2026-33263 | beveiliging | [core:5fde53de4e](https://github.com/dovecot/core/commit/5fde53de4ebdf791a5fe583d4f8e52b89215bc7c) | 83% |
| 150 | `debian/0001-dsync-Avoid-potentially-excessive-data-stack-growth-.patch` | CVE-2026-33606 | beveiliging | [core:bd707cab9d](https://github.com/dovecot/core/commit/bd707cab9decd4a069c9cdfd3e28d28cf9346fdd) | 75% |
| 151 | `debian/0002-dsync-Fix-escaping-mail-or-attribute-value-that-begi.patch` | CVE-2026-33606 | beveiliging | [core:7d782e5f5e](https://github.com/dovecot/core/commit/7d782e5f5e51f63483393a460594d6a8f920b6d6) | 67% |
| 152 | `debian/0001-imap-Extract-side-channel-ostream-creation-into-help.patch` | CVE-2026-40203 | beveiliging | [core:34787cb86a](https://github.com/dovecot/core/commit/34787cb86a0147d987ab821772d310faab048ba6) | 96% |
| 153 | `debian/0002-imap-Recreate-multiplex-ostream-side-channel-after-u.patch` | CVE-2026-40203 | beveiliging | [core:c7d4e41586](https://github.com/dovecot/core/commit/c7d4e41586ac8049839529ab20f36c6fbb485112) | 88% |
| 154 | `debian/0003-lib-compression-Add-o_stream_deflate_reset_dict.patch` | CVE-2026-40203 | beveiliging | [core:34c2a1e6b2](https://github.com/dovecot/core/commit/34c2a1e6b2373afcf0e11e7a1387aced82669b9d) | 98% |
| 155 | `debian/0004-imap-login-Add-dict_reset-side-channel-command-to-im.patch` | CVE-2026-40203 | beveiliging | [core:dd2cd9fec9](https://github.com/dovecot/core/commit/dd2cd9fec90267ed9b34e93a46a26b36fbbb457f) | 93% |
| 156 | `debian/0005-imap-Add-imap_compress_on_proxy-hidden-setting.patch` | CVE-2026-40203 | beveiliging | [core:da832e63e9](https://github.com/dovecot/core/commit/da832e63e91d640e9a4bc57189c488cd97d99477) | 86% |
| 157 | `debian/0006-imap-Reset-DEFLATE-dictionary-after-every-tagged-rep.patch` | CVE-2026-40203 | beveiliging | [core:bc04ca866c](https://github.com/dovecot/core/commit/bc04ca866cbdd9a3228816fbc302c2024d207995) | 94% |
| 158 | `debian/0001-submission-Fix-settings-leak-on-error-paths-in-clien.patch` | CVE-2026-42008 | beveiliging | [core:335abc7765](https://github.com/dovecot/core/commit/335abc77650a69860ff522ba87e714173a4e6049) | 50% |
| 159 | `debian/0002-auth-Fix-prefixing-forward_fields-without-a-value-fr.patch` | CVE-2026-42008 | beveiliging | [core:7e60077caf](https://github.com/dovecot/core/commit/7e60077cafabc3626a6bd7071b753e1c57415558) | 67% |
| 160 | `debian/0001-lib-imap-urlauth-Fix-leaking-uninitialized-memory-in.patch` | CVE-2026-42392 | beveiliging | [core:48d8141049](https://github.com/dovecot/core/commit/48d8141049f7150a0469a4efe68669fbf8bcbb24) | 75% |
| 161 | `debian/0001-lib-Add-str_equals_timing_safe.patch` | CVE-2026-42393 | beveiliging | [core:17212df02d](https://github.com/dovecot/core/commit/17212df02d002be8b310d41205b32e04da666a4b) | 100% |
| 162 | `debian/0002-doveadm-Avoid-leaking-doveadm_password-or-doveadm_ap.patch` | CVE-2026-42393 | beveiliging | [core:647e76a865](https://github.com/dovecot/core/commit/647e76a865ba173f6182e211c57ec3c2942a6b04) | 86% |
| 163 | `debian/0001-login-common-Fix-crash-when-XCLIENT-FORWARD-base64-c.patch` | CVE-2026-42395 | beveiliging | [core:0a1adbe37e](https://github.com/dovecot/core/commit/0a1adbe37e03e859681bab6186494600b1c708ac) | 83% |
| 164 | `debian/0002-login-common-Avoid-array_front-panic-on-empty-forwar.patch` | CVE-2026-42395 | beveiliging | [core:991780f2a9](https://github.com/dovecot/core/commit/991780f2a9d567f9c2f4b136d96b0b35e1d8e9e1) | 67% |
| 165 | `directadmin/dovecot-log-pid.patch` | - | DirectAdmin | - | - |
| 166 | `upstream/core-58b051c84-istream-binary-converter-heap-use-after-free.patch` | - | upstream-fix zonder CVE | [core:58b051c840](https://github.com/dovecot/core/commit/58b051c840a2863a729b96ea772f29ac1198eedf) | 100% |

## Bewust niet toegepast

| Patch | Reden |
|---|---|
| `debian/skip-rfc-subdir.patch` | Debian-specifiek (DFSG): Debian verwijdert pigeonhole/doc/rfc uit de orig-tarball; de upstream-tarball bevat die map wel. |
| `debian/Use-_FORTIFY_SOURCE-level-3.patch` | Debian-specifiek (bouwvlaggen): wijzigt alleen m4; _FORTIFY_SOURCE=3 vereist GCC >= 12, op GCC 8.5/glibc 2.28 geen effect. Upstream-standaard (=2 via --enable-hardening) blijft actief. |
| `debian/fit-32-bit-test-integers.patch` | Debian-specifiek (alleen unit-test op 32-bit architecturen); niet van toepassing op x86-64. |
| `debian/fix-man-errors.patch` | Debian-specifiek (alleen groff-opmaak van manpages); geen functionele wijziging. |
| `directadmin/dovecot-maildirlock.patch` | Wijzigt src/util/maildirlock.c, dat in Dovecot 2.4 niet meer bestaat; hoort bij de afzonderlijk gebouwde DirectAdmin-tool maildirlock. |
| `directadmin/dovecot-2.4.2-min-lua-version.patch` | Wijzigt de gegenereerde configure van 2.4.2+ (Lua >= 5.3); niet van toepassing op 2.4.1-4 en Lua staat uit (--with-lua=no in configure.dovecot). |
