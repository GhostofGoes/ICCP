# Peer programs for tests

This note records how to build and run three other implementations as test peers for MMS and the layers below it.

- Date: 2026-12-23.
- Scope: `libiec61850`, `rusty-iccp`, and `telcon-tase2`, their programs, wire defaults, known limits, and TLS options.
- Method: read from source at the pinned commits below. Nothing was built or run, and no container was started.
- Each statement about behavior comes from the source. A test run can show something different.

File references are links to `path:line` at the pinned commit of the peer in that section.

| Peer | Pinned commit | Commit date | Server program | Client program |
|---|---|---|---|---|
| `libiec61850` | `36ed085d` | 2026-12-09 | `server_example_basic_io` | `mms_utility`, plus a harness for release and write |
| `rusty-iccp` | `57f1315` | 2026-11-24 | Harness needed | Harness needed |
| `telcon-tase2` | `c84e119` | 2026-06-11 | `tase2-server` | `tase2-client` |

## libiec61850

### Repository, pin, and license

- Repository: <https://github.com/mz-automation/libiec61850>. The default branch is `v1.6_develop`.
- Newest commit: [`852d5ec`](https://github.com/mz-automation/libiec61850/commit/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8), 2026-12-14. It is 9 days old.
- Newest release tag: [`v1.6.3`](https://github.com/mz-automation/libiec61850/releases/tag/v1.6.3), commit `852d5ec`, released 2026-12-16. It is 7 days old.
- Newest tag that is 14 days old or more: [`v1.6.2.1`](https://github.com/mz-automation/libiec61850/releases/tag/v1.6.2.1).
- That tag is commit `6e7a603c771d6124cd3cafea7ec38b7e0f2e7aaf`, dated 2026-07-24 and released 2026-09-24.
- Pin: [`36ed085dee95a5efd8e6b1c9a4af77e10ef05f47`](https://github.com/mz-automation/libiec61850/commit/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47), dated 2026-12-09.
- The pin is the newest commit with a date of 2026-12-09 or earlier. It reached the default branch in a merge on 2026-12-10.
- License: [`COPYING`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/COPYING) holds GPL version 3. The source headers add "or any later version" ([`src/mms/iso_server/iso_server.c:10-11`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_server/iso_server.c#L10-L11)). SPDX: `GPL-3.0-or-later`.

The parent of the pin, `5213a28`, is the newest first-parent commit of the default branch that is 14 days old. Do not pin it.
On that commit, `MmsConnection_destroy` waits for a lock that the connect call holds and never releases.
See [`src/mms/iso_mms/client/mms_client_connection.c:2035`](https://github.com/mz-automation/libiec61850/blob/5213a28e4f6953764a94b714719d73b08ad1423b/src/mms/iso_mms/client/mms_client_connection.c#L2035) and [`src/mms/iso_mms/client/mms_client_connection.c:1737-1766`](https://github.com/mz-automation/libiec61850/blob/5213a28e4f6953764a94b714719d73b08ad1423b/src/mms/iso_mms/client/mms_client_connection.c#L1737-L1766).
From the source, each client program then hangs at exit. The pin removes the lock.
The tag `v1.6.2.1` does not have this lock. It also lacks the later server fixes.

### Changes since the reviewed commit

The earlier notes reviewed `852d5ec`, which is `v1.6.3`. That commit is newer than the pin.
The pin does not have these changes:

- Stricter length checks in the Presentation parsers, including a fix for a read out of bounds ([`8c3d2bf`](https://github.com/mz-automation/libiec61850/commit/8c3d2bf69c1cc3f30fe87f89a37a6d69cccd7c70)).
- A fix for undefined behavior in the decoding of a BER length ([`238d943`](https://github.com/mz-automation/libiec61850/commit/238d943124ee326f99c58c843300532a443592c9)).
- A fix for a race in which a connected client goes back to the connecting state ([`6c59b8c`](https://github.com/mz-automation/libiec61850/commit/6c59b8cb98b230083e1dc155f217c45dadc373b3)).
- A fix for unsupported floating-point widths ([`c1e1aa7`](https://github.com/mz-automation/libiec61850/commit/c1e1aa7db6e75b2453cace3d5b8037fd043b6a24)).

The two example programs below did not change between the pin and `v1.6.3`.
The library at the pin reports version 1.6.2 ([`CMakeLists.txt:13-16`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/CMakeLists.txt#L13-L16)).

### Build

- Build system: CMake, or plain Make. This note uses CMake ([`README.md:163-182`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/README.md?plain=1#L163-L182)).
- Documented commands: `mkdir build`, `cd build`, `cmake ..`, `make` ([`README.md:171-176`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/README.md?plain=1#L171-L176)).
- For the two programs only: `cmake -S . -B build`, then `cmake --build build --target server_example_basic_io mms_utility`.
- The binaries are in `build/examples/server_example_basic_io/` and `build/examples/mms_utility/`.
- Debian packages: `build-essential` and `cmake` ([`README.md:167`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/README.md?plain=1#L167)), plus `git` and `ca-certificates` to fetch the source.
- Toolchain: a C compiler and CMake 3.5.1 or later ([`CMakeLists.txt:1`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/CMakeLists.txt#L1)). The project names no compiler version.
- Downloads: none during the build. The repository has no submodule file. TLS needs an archive that you add by hand.

Two build options help a test:

- `-DCONFIG_MMS_RAW_MESSAGE_LOGGING=1` makes `mms_utility -m` print each MMS PDU ([`config/stack_config.h.cmake:241`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/config/stack_config.h.cmake#L241), [`examples/mms_utility/mms_utility.c:213-214`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L213-L214)).
- `-DDEBUG_COTP=ON`, `-DDEBUG_ISO_SERVER=ON`, and `-DDEBUG_MMS_SERVER=ON` add server logs ([`CMakeLists.txt:73-86`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/CMakeLists.txt#L73-L86)).

The Make build uses a different configuration file. For example, it allows 100 TCP clients and CMake allows 5.
See [`config/stack_config.h:57`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/config/stack_config.h#L57) and [`CMakeLists.txt:29`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/CMakeLists.txt#L29).

### Server program

Path: `examples/server_example_basic_io/`. It is an IEC 61850 server, so its data model follows IEC 61850 and not TASE.2.

- Arguments: one optional TCP port. The default is 102 ([`examples/server_example_basic_io/server_example_basic_io.c:104-108`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L104-L108)).
- It listens on all addresses ([`src/mms/iso_mms/server/mms_server.c:776-796`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_server.c#L776-L796)). It accepts 2 MMS connections ([`examples/server_example_basic_io/server_example_basic_io.c:134`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L134)).
- It does not check the transport, session, or presentation selectors of the caller ([`src/mms/iso_server/iso_connection.c:254-328`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_server/iso_connection.c#L254-L328)).
- It skips the called AP title and AE qualifier ([`src/mms/iso_acse/acse.c:319-328`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_acse/acse.c#L319-L328)).
- It sets no authenticator, so it accepts a caller with or without authentication ([`src/mms/iso_acse/acse.c:87-99`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_acse/acse.c#L87-L99)).
- Identify answers with model `basic io` and revision `1.6.0` ([`examples/server_example_basic_io/server_example_basic_io.c:143`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L143)).

Data model for name lists and reads:

- One domain: `simpleIOGenericIO` ([`examples/server_example_basic_io/static_model.c:2176`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/static_model.c#L2176), [`src/iec61850/server/mms_mapping/mms_mapping.c:2149`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/iec61850/server/mms_mapping/mms_mapping.c#L2149)).
- Named variables: the logical nodes `LLN0`, `LPHD1`, and `GGIO1`, and each path below them, for example `GGIO1$MX$AnIn1$mag$f` ([`config/stack_config.h.cmake:191`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/config/stack_config.h.cmake#L191)).
- A constant value to read: `LLN0$DC$NamPlt$vendor` ([`examples/server_example_basic_io/static_model.c:2200`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/static_model.c#L2200)).
- The analog values `AnIn1` to `AnIn4` change each 100 ms ([`examples/server_example_basic_io/server_example_basic_io.c:188-227`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L188-L227)).
- Named variable lists: `LLN0$Events` (4 members), `LLN0$Events2` (4), and `LLN0$Measurements` (8) ([`examples/server_example_basic_io/static_model.c:60-66`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/static_model.c#L60-L66), [`examples/server_example_basic_io/static_model.c:210-216`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/static_model.c#L210-L216)).
- The `DC` variables are writable ([`examples/server_example_basic_io/server_example_basic_io.c:166-170`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L166-L170)).
- The model has report control blocks, so a client can ask for InformationReport PDUs ([`examples/server_example_basic_io/static_model.c:2158`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/static_model.c#L2158), [`examples/iec61850_client_example1/client_example1.c:120-147`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/iec61850_client_example1/client_example1.c#L120-L147)).

### Client programs

`mms_utility` in `examples/mms_utility/` is the MMS-level client.

| Argument | Effect |
|---|---|
| `-h <host>`, `-p <port>` | Peer address. Defaults: `localhost`, 102 |
| `-l <size>` | Local detail. Default 65000 |
| `-i` | Identify |
| `-d` | GetNameList of domains |
| `-t <domain>` | GetNameList of named variables, then of journals |
| `-a <domain>` | Domain for the next three arguments. It is necessary for them |
| `-r <name>` | Read one variable |
| `-v <list>` | Read the values of a named variable list |
| `-z <list>` | GetNamedVariableListAttributes |
| `-m` | Print raw MMS PDUs, with the build option above |

Source: [`examples/mms_utility/mms_utility.c:102-204`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L102-L204).

- Request order, whatever the argument order: Identify, domains, named variables, journals, journal entries, Read, list values, list directory ([`examples/mms_utility/mms_utility.c:228-501`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L228-L501)).
- On success it prints `MMS connected.`, then `Read SUCCESS` for a read ([`examples/mms_utility/mms_utility.c:216-226`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L216-L226), [`examples/mms_utility/mms_utility.c:419`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L419)).
- It sends no Conclude and no release. It closes the TCP connection ([`examples/mms_utility/mms_utility.c:542-551`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L542-L551), [`src/mms/iso_client/iso_client_connection.c:780-788`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_client/iso_client_connection.c#L780-L788)).

`iec61850_client_example5` takes `<host> <port>`. It sends non-default selectors, AP titles, and a password authentication value.
It then aborts, and it never exits ([`examples/iec61850_client_example5/client_example5.c:19-95`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/iec61850_client_example5/client_example5.c#L19-L95)).
Its called transport selector has 3 octets and its calling session selector has 5.
A test can use it for the ACSE authentication field and for ABRT, and must stop it.

`iec61850_client_example1` takes `<host> <port>`. It needs the IEC 61850 names of the basic I/O model, so it does not fit our server.

### Harness for release, write, and define

No example calls Conclude or release, and `mms_utility` does not write or define.
A small C program in our repository can do that with the public header `mms_client_connection.h`.
The calls are `MmsConnection_create`, `MmsConnection_connect`, and `MmsConnection_writeVariable`.
Then come `MmsConnection_defineNamedVariableList`, `MmsConnection_deleteNamedVariableList`, `MmsConnection_conclude`, and `MmsConnection_destroy`.
`MmsConnection_conclude` sends the MMS Conclude. The library then sends FINISH with RLRQ ([`src/mms/iso_mms/client/mms_client_connection.c:1292-1304`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_connection.c#L1292-L1304)).

The harness links a GPL library. This note reads that a distributed harness binary falls under `GPL-3.0-or-later`.
That reading is not legal advice.
This matches the license of our project.

### Readiness and exit

- The server prints `Using libIEC61850 version ...` before it listens. It prints nothing when the listen succeeds ([`examples/server_example_basic_io/server_example_basic_io.c:110-184`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L110-L184)).
- It prints `Connection opened` and `Connection closed` ([`examples/server_example_basic_io/server_example_basic_io.c:69-76`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L69-L76)).
- These are `printf` calls with no flush. In a pipe the output is probably buffered, so use `stdbuf -oL`.
- A test must probe the TCP port to learn that the server is ready.
- A bind failure is silent. `IedServer_start` marks the server as running in each case ([`src/iec61850/server/impl/ied_server.c:877-893`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/iec61850/server/impl/ied_server.c#L877-L893)).
- SIGINT stops the server with exit code 0 ([`examples/server_example_basic_io/server_example_basic_io.c:184-236`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/server_example_basic_io/server_example_basic_io.c#L184-L236)). It has no SIGTERM handler.
- `mms_utility` exits with 0, or with the `MmsError` value of a failed request ([`examples/mms_utility/mms_utility.c:216-224`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L216-L224), [`examples/mms_utility/mms_utility.c:551`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L551)).
- An unknown option prints the help text and exits with 0 ([`examples/mms_utility/mms_utility.c:200-202`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L200-L202)).

### Values on the wire

| Value | Server | Client | Source |
|---|---|---|---|
| COTP TPDU size | Smaller of the proposal and 8192. Accepts codes 7 to 13 | Proposes 8192 | [`config/stack_config.h.cmake:64`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/config/stack_config.h.cmake#L64), [`src/mms/iso_cotp/cotp.c:495`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_cotp/cotp.c#L495) |
| Transport selector | Echoes. Rejects more than 4 octets | `00 01` both | [`src/mms/iso_cotp/cotp.c:514-537`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_cotp/cotp.c#L514-L537), [`src/mms/iso_mms/client/mms_client_connection.c:1686`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_connection.c#L1686) |
| Session selector | ACCEPT echoes the called selector only. Up to 16 octets | `00 01` both | [`src/mms/iso_session/iso_session.c:475`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_session/iso_session.c#L475), [`src/mms/iso_mms/client/mms_client_connection.c:1687`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_connection.c#L1687) |
| Session version and requirement | Accepts version 2 only | Version 2, duplex `00 02` | [`src/mms/iso_session/iso_session.c:75-86`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_session/iso_session.c#L75-L86), [`src/mms/iso_session/iso_session.c:287-300`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_session/iso_session.c#L287-L300) |
| Presentation selector | Always answers `00 00 00 01` | `00 00 00 01` both | [`src/mms/iso_presentation/iso_presentation.c:38`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_presentation/iso_presentation.c#L38), [`src/mms/iso_mms/client/mms_client_connection.c:1688`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_connection.c#L1688) |
| Context list | Accepts ACSE and MMS | ID 1: `2.2.1.0.1`. ID 3: `1.0.9506.2.1`. Transfer syntax `2.1.1` | [`src/mms/iso_presentation/iso_presentation.c:150-181`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_presentation/iso_presentation.c#L150-L181) |
| Application context | Replies `1.0.9506.2.3`. Does not check the request | Sends `1.0.9506.2.3` | [`src/mms/iso_acse/acse.c:35`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_acse/acse.c#L35), [`src/mms/iso_acse/acse.c:319-321`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_acse/acse.c#L319-L321) |
| AP title and AE qualifier | Sends none | Called `1.1.1.999.1`, 12. Calling `1.1.1.999`, 12 | [`src/mms/iso_mms/client/mms_client_connection.c:1691-1693`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_connection.c#L1691-L1693) |
| Local detail | Smaller of the proposal and 65000. Minimum 128 | 65000 | [`src/mms/iso_mms/server/mms_association_service.c:343-367`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L343-L367) |
| Outstanding services | Caps each at 5 | 5 and 5 | [`src/mms/iso_mms/server/mms_association_service.c:369-382`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L369-L382), [`config/stack_config.h.cmake:252-255`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/config/stack_config.h.cmake#L252-L255) |
| Nesting level | Echoes. 10 if absent | 10 | [`src/mms/iso_mms/server/mms_association_service.c:309-311`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L309-L311), [`src/mms/inc_private/mms_common_internal.h:33`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/inc_private/mms_common_internal.h#L33) |
| Version | 1 | 1 | [`src/mms/iso_mms/server/mms_association_service.c:84`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L84), [`src/mms/iso_mms/client/mms_client_initiate.c:99-102`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_initiate.c#L99-L102) |
| Parameter CBB | Proposal AND `f1 00` | `f1 00`, 11 bits | [`src/mms/iso_mms/server/mms_association_service.c:68-89`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L68-L89), [`src/mms/iso_mms/client/mms_client_initiate.c:104-109`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_initiate.c#L104-L109) |
| Services supported | `ee 1c 00 00 00 00 00 00 00 01 18` for this example | `ee 1c 00 00 04 08 00 00 79 ef 18` | [`src/mms/iso_mms/server/mms_association_service.c:91-153`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L91-L153), [`src/mms/iso_mms/client/mms_client_initiate.c:39`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_initiate.c#L39) |

The server value for services supported is computed from the code and the settings of the example. It was not observed.

### Defects and limits

- The session parser reads a single-octet SPDU length only. Keep each SPDU to it at 254 octets or less ([`src/mms/iso_session/iso_session.c:541-565`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_session/iso_session.c#L541-L565)).
- The client needs an 85-bit services-supported string in the Initiate response. A shorter string fails the connect ([`src/mms/iso_mms/client/mms_client_initiate.c:154-164`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_initiate.c#L154-L164)).
- The server reads the proposed CBB only when its content is 3 octets. Other lengths give an empty CBB ([`src/mms/iso_mms/server/mms_association_service.c:280-295`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_association_service.c#L280-L295)).
- A proposed context other than ACSE or MMS closes the connection with no answer ([`src/mms/iso_presentation/iso_presentation.c:354-360`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_presentation/iso_presentation.c#L354-L360)).
- A failed association closes the connection. The server sends no REFUSE and no AARE rejection ([`src/mms/iso_server/iso_connection.c:263-288`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_server/iso_connection.c#L263-L288)).
- The server drops data on an unknown context with no answer ([`src/mms/iso_server/iso_connection.c:375-380`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_server/iso_connection.c#L375-L380)).
- A domain-specific list can be defined only as `<logical node>$<name>`, for example `LLN0$x`. Other names give object-non-existent ([`src/iec61850/server/mms_mapping/mms_mapping.c:4350-4378`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/iec61850/server/mms_mapping/mms_mapping.c#L4350-L4378)).
- The server reads each member of a new list as domain-specific. It does not check the kind of the name ([`src/mms/iso_mms/server/mms_named_variable_list_service.c:422-433`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_named_variable_list_service.c#L422-L433)).
- The server has no VMD-scope named variables. A read of one fails, and their name list gives an error ([`config/stack_config.h.cmake:194`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/config/stack_config.h.cmake#L194), [`src/mms/iso_mms/server/mms_get_namelist_service.c:822-830`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_get_namelist_service.c#L822-L830)).
- So it cannot stand in for the VMD-scope variables of TASE.2.
- An unknown confirmed service gets a Reject. So does an unknown PDU type ([`src/mms/iso_mms/server/mms_server_connection.c:825`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_server_connection.c#L825)).
- `mms_utility -t` also asks for journals. If our server answers that with an error, the exit code is not 0 ([`examples/mms_utility/mms_utility.c:291-312`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/mms_utility/mms_utility.c#L291-L312)).
- The connect race above is still in the pin ([`src/mms/iso_mms/client/mms_client_connection.c:2064-2066`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/client/mms_client_connection.c#L2064-L2066)). A client can rarely hang in connect.
- The Presentation parsers at the pin lack the stricter checks. Malformed input tests can crash the server.

### Earlier claims checked

| Claim | Result at the pin |
|---|---|
| The server does not answer the release request after Conclude | Not supported by the source. It answers FINISH with DISCONNECT and RLRE ([`src/mms/iso_server/iso_connection.c:405-449`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_server/iso_connection.c#L405-L449)) |
| The server refuses a list with a domain-specific name | Partly correct. It accepts `<logical node>$<name>` |
| The server negotiates no parameter CBB | Depends on the length of the proposed CBB, as above |
| TPDU size 8192, codes 7 to 13 | Confirmed |
| Transport selector longer than 4 octets is rejected | Confirmed |
| Initiate: caps 5, echoes nesting, CBB AND `F1 00` | Confirmed |
| GetNameList encodes `moreFollows` only when false | Confirmed ([`src/mms/iso_mms/server/mms_get_namelist_service.c:504-505`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_mms/server/mms_get_namelist_service.c#L504-L505)) |

This note did not check the limits on large Read responses, large reports, or data depth.

### TLS

- The library needs mbedtls 2.28 or 3.6.0 unpacked in `third_party/mbedtls/`, or an OpenSSL 3.5.7 SDK ([`README.md:87-131`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/README.md?plain=1#L87-L131)).
- The build then adds `tls_server_example` and `tls_client_example` ([`examples/CMakeLists.txt:62-65`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/CMakeLists.txt#L62-L65)).
- The TLS server listens on 3782 and loads its certificate files from the working folder ([`examples/tls_server_example/tls_server_example.c:131-160`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/examples/tls_server_example/tls_server_example.c#L131-L160), [`src/mms/iso_server/iso_server.c:701-704`](https://github.com/mz-automation/libiec61850/blob/36ed085dee95a5efd8e6b1c9a4af77e10ef05f47/src/mms/iso_server/iso_server.c#L701-L704)).
- `mms_utility` has no TLS option.

## rusty-iccp

### Repository, pin, and license

- Repository: <https://github.com/gazzasaur/rusty-iccp>. The default branch is `main`.
- Newest commit and pin: [`57f131529bbba2c7674067bf28f15f847f36dc84`](https://github.com/gazzasaur/rusty-iccp/commit/57f131529bbba2c7674067bf28f15f847f36dc84), 2026-11-24. It is 29 days old.
- Release tag: none. The repository has no tag and no GitHub release.
- License: `MIT OR Apache-2.0` ([`Cargo.toml:9`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/Cargo.toml#L9)). The `LICENSE` file holds the MIT text only.

### Changes since the reviewed commit

None. The reviewed commit is the newest commit.

### Build

- Build system: a Cargo workspace of 8 crates ([`Cargo.toml:1-3`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/Cargo.toml#L1-L3)).
- The README documents coverage commands only, not a build command ([`README.md:70-87`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/README.md?plain=1#L70-L87)).
- Command for the libraries and the examples: `cargo build --release --workspace --examples`.
- Debian packages: a C linker (`gcc`), `git`, and `ca-certificates`. A trial build must show that no crate needs more.
- Toolchain: Rust 1.88 or later. The edition is 2024 ([`Cargo.toml:8`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/Cargo.toml#L8)) and the code uses let chains ([`rusty-acse/src/messages/parsers.rs:65-66`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-acse/src/messages/parsers.rs#L65-L66)).
- Let chains became stable in [Rust 1.88.0](https://blog.rust-lang.org/2025/06/26/Rust-1.88.0/). Debian trixie ships [`rustc` 1.85.1](https://packages.debian.org/trixie/rustc), which is too old.
- A dependency can need a newer compiler than 1.88. Use the toolchain that our project pins.
- Downloads: crates from crates.io. The repository ignores `Cargo.lock` and holds none ([`.gitignore:4`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/.gitignore#L4)).
- So an upstream build takes the newest matching crates. Our harness must hold its own lock file, with the 14-day rule.

### Programs

The repository has one example for each of six crates. No example is a usable server or client program.

`rusty-iccp/examples/simple_iccp.rs` runs both sides in one process, with no arguments.
It connects to `127.0.0.1:8103` and listens on `0.0.0.0:8103` ([`rusty-iccp/examples/simple_iccp.rs:58-122`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/examples/simple_iccp.rs#L58-L122)).
Its server drops each read request ([`rusty-iccp/examples/simple_iccp.rs:176-184`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/examples/simple_iccp.rs#L176-L184)).
From the source, the client then fails at its first read.

A harness is necessary. It can use `rusty-mms-service`, without the partial TASE.2 crate.

Server calls, in order ([`rusty-iccp/examples/simple_iccp.rs:190-222`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/examples/simple_iccp.rs#L190-L222)):

1. `TcpTpktServer::listen`, then `accept`.
2. `RustyCotpResponder::new`, then `accept` with `responder()`.
3. `RustyCospAcceptorIsoStack::new`, then `RustyCoppAcceptorIsoStack::new`.
4. `RustyOsiSingleValueAcseAcceptorIsoStack::new`, then `RustyMmsAcceptorIsoStack::new`.
5. `responder`, then `RustyMmsServiceAssociation::accept`.
6. A loop on `receive_message`, with a `respond` call for each request.

Client calls: `call_mms_service` with an address and `MmsServiceConnectionParameters` ([`rusty-mms-service/src/lib.rs:560-599`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L560-L599)).
Then `identify`, `get_name_list`, `read`, `write`, `get_variable_access_attributes`, and the three list calls.
The release is `conclude_request`, `receive_message`, `complete_conclude_request`, `receive_message` ([`rusty-mms-service/src/lib.rs:111-139`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L111-L139)).

The harness chooses the port, the data model, the checks on the caller, its output, and its exit codes.
Both license options of the peer permit a `GPL-3.0-or-later` harness. Keep the notices if you distribute a binary.

### Readiness and exit

The library prints no ready line. The harness must print one after `listen` returns.
The harness must join each task that it spawns, so that a panic fails the run.

### Values on the wire

| Value | Behavior | Source |
|---|---|---|
| COTP TPDU size | Initiator proposes 2048. Responder echoes. Default 128 if absent. 4096 and 8192 are errors | [`rusty-cotp/src/service.rs:267-287`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cotp/src/service.rs#L267-L287), [`rusty-cotp/src/service.rs:302-313`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cotp/src/service.rs#L302-L313) |
| COTP class | Responder downgrades to class 0 if it can | [`rusty-cotp/src/service.rs:224-249`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cotp/src/service.rs#L224-L249) |
| Selectors | None by default. The example uses one octet `01` for each | [`rusty-mms-service/src/lib.rs:64-68`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L64-L68), [`rusty-iccp/examples/simple_iccp.rs:16-22`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/examples/simple_iccp.rs#L16-L22) |
| Selector checks | The library passes them to the caller of the API | [`rusty-copp/src/service.rs:69-86`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-copp/src/service.rs#L69-L86) |
| Session | Version 2 only, duplex. The CONNECT holds a TSDU maximum size parameter | [`rusty-cosp/src/service/connect.rs:22-32`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cosp/src/service/connect.rs#L22-L32), [`rusty-cosp/src/message/connect.rs:72-75`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cosp/src/message/connect.rs#L72-L75) |
| Session ACCEPT | No session selector | [`rusty-cosp/src/service/accept.rs:56-85`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cosp/src/service/accept.rs#L56-L85) |
| Context list | ID 1: `2.2.1.0.1`. ID 3: `1.0.9506.2.1`. Transfer syntax `2.1.1` | [`rusty-acse/src/service.rs:36-45`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-acse/src/service.rs#L36-L45), [`rusty-mms/src/service.rs:468`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/service.rs#L468) |
| Presentation result | Responder accepts exactly two contexts, whatever the proposal holds | [`rusty-copp/src/service.rs:126-133`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-copp/src/service.rs#L126-L133) |
| Application context | `1.0.9506.2.3`. Responder echoes the request | [`rusty-mms-service/src/lib.rs:573`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L573), [`rusty-acse/src/api.rs:52-63`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-acse/src/api.rs#L52-L63) |
| AP title and AE qualifier | None by default. The example uses `1.2.3.1` and 1. Responder echoes the called values | [`rusty-iccp/examples/simple_iccp.rs:16-22`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/examples/simple_iccp.rs#L16-L22), [`rusty-acse/src/api.rs:57-58`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-acse/src/api.rs#L57-L58) |
| Local detail | Absent by default. Responder echoes | [`rusty-mms-service/src/lib.rs:86`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L86), [`rusty-mms/src/service.rs:522-527`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/service.rs#L522-L527) |
| Outstanding services | 10 and 10. Responder echoes | [`rusty-mms-service/src/lib.rs:91-92`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L91-L92) |
| Nesting level | 2. Responder echoes | [`rusty-mms-service/src/lib.rs:93`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L93) |
| Version | 1 | [`rusty-mms-service/src/lib.rs:591`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L591) |
| Parameter CBB | `e1 00` (str1, str2, vnam, vlis). Responder sends the same | [`rusty-mms/src/parameters.rs:35-66`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/parameters.rs#L35-L66), [`rusty-mms/src/service.rs:528-537`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/service.rs#L528-L537) |
| Services supported | `6e 1c 00 00 00 00 00 00 00 01 10` from `call_mms_service` and from the responder | [`rusty-mms-service/src/lib.rs:95-106`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L95-L106), [`rusty-mms/src/parameters.rs:93-140`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/parameters.rs#L93-L140) |

The two bit strings are computed from the code. They were not observed.

### Defects and limits

- A CR or CC with a TPDU size of 4096 or 8192 fails the connection. Our stack must use 2048 or less with this peer ([`rusty-cotp/src/service.rs:277-279`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-cotp/src/service.rs#L277-L279)).
- The `libiec61850` client proposes 8192, so it cannot connect to this peer.
- The MMS reader ignores a PDU that it does not know, and waits for the next one ([`rusty-mms/src/service.rs:596-605`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/service.rs#L596-L605)).
- Confirmed error and Reject are such PDUs. A request that gets one of them never returns. Put a timeout on each harness call.
- A confirmed response or a non-report unconfirmed PDU in `receive_message` reaches `todo!` and panics ([`rusty-mms-service/src/lib.rs:424-449`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/lib.rs#L424-L449)).
- An unknown confirmed request returns a read error. The peer sends no Reject ([`rusty-mms/src/pdu/confirmedrequest.rs:40-47`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/pdu/confirmedrequest.rs#L40-L47)).
- The initiator panics if the association ends in a Presentation abort ([`rusty-acse/src/service.rs:55-56`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-acse/src/service.rs#L55-L56)).
- A received user abort is reported as a release response ([`rusty-acse/src/service.rs:242-259`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-acse/src/service.rs#L242-L259)).
- The initiator does not check the AARE result ([`rusty-mms/src/service.rs:466-469`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/service.rs#L466-L469)). It cannot test our rejection path well.
- The data parser rejects binary time and some other types ([`rusty-mms/src/service.rs:219-244`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms/src/service.rs#L219-L244)).
- The responder echoes the variable list in a Read response when the request omits `specificationWithResult` ([`rusty-mms-service/src/message.rs:202-217`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-mms-service/src/message.rs#L202-L217)).
- The TASE.2 server code reaches `todo!` for three services ([`rusty-iccp/src/lib.rs:664-666`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/src/lib.rs#L664-L666)). A harness without that crate avoids them.
- The TASE.2 server code sends no read response when the application answers an item ([`rusty-iccp/src/lib.rs:340-350`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/src/lib.rs#L340-L350)).

### Earlier claims checked

- Confirmed: the `todo!` calls, the missing ABRT, the missing Confirmed error and Reject, and the Initiate defaults of the client.
- Confirmed: the missing read response of the TASE.2 layer.
- Added: the TPDU size limit, the silent wait on an error PDU, the minimum compiler, and the missing lock file.
- Clarified: the server behavior of the TASE.2 layer is in `receive_message` ([`rusty-iccp/src/lib.rs:565-600`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/rusty-iccp/src/lib.rs#L565-L600)). The type `RustyIccpServer` has no behavior.

### TLS

None. The README lists a TLS transport layer as not started ([`README.md:68`](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/README.md?plain=1#L68)).

## telcon-tase2

### Repository, pin, and license

- Repository: <https://github.com/janfietz/telcon-tase2>. The default branch is `main`.
- Newest commit and pin: [`c84e119564d80d2b5484fbb211ff0565945104c5`](https://github.com/janfietz/telcon-tase2/commit/c84e119564d80d2b5484fbb211ff0565945104c5), 2026-06-11.
- Release tag: none. The repository has no tag and no GitHub release.
- License: `MIT OR Apache-2.0` ([`Cargo.toml:16`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/Cargo.toml#L16)), with `LICENSE-MIT` and `LICENSE-APACHE`.

### Changes since the reviewed commit

None. The reviewed commit is the newest commit.

### Build

- Build system: a Cargo workspace with a committed `Cargo.lock`.
- Documented command: `cargo build -p tase2-test-tools --bins` ([`README.md:194`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/README.md?plain=1#L194)).
- For an image: `cargo build --locked --release -p tase2-test-tools --bins`.
- Debian packages: a C linker (`gcc`), `git`, and `ca-certificates`.
- Toolchain: the manifest declares Rust 1.83 ([`Cargo.toml:14`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/Cargo.toml#L14)). The lock file needs more.
- The locked [`clap` 4.6.1](https://crates.io/api/v1/crates/clap/4.6.1) declares Rust 1.85 ([`Cargo.lock:146-147`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/Cargo.lock#L146-L147)). So does `getrandom` 0.4.2.
- The [CI run at the pin](https://github.com/janfietz/telcon-tase2/actions/runs/27373084088) failed. The failed jobs are the 1.83 build, the Windows tests, and a dependency guard.
- Downloads: crates from crates.io only. The project has no submodule.

### Server program

`tase2-server`, from `crates/tase2-test-tools/src/bin/server.rs`.

- Start: `tase2-server daemon --addr <IP:port>`, with optional `--restricted` ([`crates/tase2-test-tools/src/bin/server.rs:69-78`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L69-L78)).
- The default address is `127.0.0.1:10502`. In a container, give `--addr 0.0.0.0:<port>` ([`crates/tase2-test-tools/src/transport.rs:29-36`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/transport.rs#L29-L36)).
- A control socket, `--control <path>`, takes commands. The default is `/tmp/tase2-test-server.sock` ([`crates/tase2-test-tools/src/bin/server.rs:39`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L39)).
- It accepts many associations ([`crates/tase2-test-tools/src/bin/server.rs:437-478`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L437-L478)).
- It does not check the selectors, AP title, or AE qualifier of the caller. It checks the application context ([`crates/mms-proto/src/assoc/state.rs:455-471`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L455-L471)).

Data model:

- One domain: `ICC1` ([`crates/tase2-test-tools/src/points.rs:49`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/points.rs#L49)).
- 75 named variables: 15 kinds, each `_001` to `_005`, for example `Real_002` ([`crates/tase2-test-tools/src/points.rs:70-90`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/points.rs#L70-L90)).
- One named variable list: `DS_Default`, with 4 special names and 3 points ([`crates/tase2-test-tools/src/points.rs:182-193`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/points.rs#L182-L193)).
- `Real_001`, `Disc_001`, and `State_001` change by themselves ([`crates/tase2-test-tools/src/points.rs:255-283`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/points.rs#L255-L283)). Read a different point, or stop the simulator.
- Devices: `Cmd_Direct`, `Sbo_Cmd`, `SetReal_Direct`, and `Cmd_Tagged` ([`crates/tase2-test-tools/src/points.rs:212-233`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/points.rs#L212-L233)).
- Eight transfer sets, `DSTransferSet1` to `DSTransferSet8` ([`crates/tase2/src/reporter.rs:45`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/src/reporter.rs#L45)).
- A `Bilateral_Table_ID`, value `BLT-DEMO`, only with `--restricted` ([`crates/tase2-test-tools/src/bin/server.rs:360-376`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L360-L376)).
- No `TASE2_Version` and no `Supported_Features`, as note 08 records.

### Client program

`tase2-client`, from `crates/tase2-test-tools/src/bin/client.rs`.

- Start: `tase2-client daemon --addr <IP:port>`, with optional `--control <path>` ([`crates/tase2-test-tools/src/bin/client.rs:81-89`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L81-L89)).
- `--addr` takes an IP address, not a host name ([`crates/tase2-test-tools/src/transport.rs:14-20`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/transport.rs#L14-L20)).
- The daemon opens the association first, then binds its control socket ([`crates/tase2-test-tools/src/bin/client.rs:799-869`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L799-L869)).
- After that it sends a request only when a subcommand asks for one.
- Subcommands: `read`, `write`, `name-list`, `dataset define|read|delete`, `transfer-set`, `ts-disable`, `select`, `operate`, and `status`.
- More subcommands: `read-tag`, `set-tag`, `blt-id`, `reports`, `events`, and `shutdown` ([`crates/tase2-test-tools/src/bin/client.rs:46-79`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L46-L79)).
- Each subcommand takes `--socket <path>` and prints one JSON line. `read` needs `--name` and `--kind`, for example `--kind real`.
- `name-list` asks for points or data sets. It cannot ask for the domain list ([`crates/tase2-test-tools/src/bin/client.rs:506-512`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L506-L512)).
- The client program sends no Identify and no GetVariableAccessAttributes.
- `shutdown` sends no Conclude. The daemon drops the connection ([`crates/tase2-test-tools/src/bin/client.rs:875-879`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L875-L879), [`crates/tase2/src/driver.rs:148-158`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/src/driver.rs#L148-L158)).

The library example `simple_client` does send Conclude, but it connects to `127.0.0.1:102` only ([`crates/tase2/examples/simple_client.rs:32-36`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/examples/simple_client.rs#L32-L36)).
A test of release from this peer needs a small harness that calls `Tase2Client::connect` and `release`.

### Readiness and exit

- The server logs `TASE.2 server listening` to standard error ([`crates/tase2-test-tools/src/bin/server.rs:434-435`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L434-L435)).
- Do not use the server control socket as the ready signal. The server creates it before it binds the TCP port ([`crates/tase2-test-tools/src/bin/server.rs:423-434`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L423-L434)).
- The client control socket appears only after the association is up.
- `tase2-server shutdown` and `tase2-client shutdown` stop the daemons ([`crates/tase2-test-tools/src/bin/server.rs:474-482`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L474-L482)).
- The daemons install no signal handler. As process 1 in a container, they need an init process.
- A normal stop gives exit code 0. A startup error returns from `main` as an error, which gives 1 ([`crates/tase2-test-tools/src/bin/server.rs:495-573`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/server.rs#L495-L573), [`crates/tase2-test-tools/src/bin/client.rs:894-906`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L894-L906)).
- A client subcommand exits with 0 when the answer says `ok: false`. A test must read the JSON ([`crates/tase2-test-tools/src/bin/client.rs:885-891`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/bin/client.rs#L885-L891)).

### Values on the wire

| Value | Default | Source |
|---|---|---|
| COTP TPDU size | Proposes 1024. Takes the smaller value | [`crates/mms-proto/src/assoc/config.rs:64`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/config.rs#L64), [`crates/mms-proto/src/assoc/state.rs:712-717`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L712-L717) |
| Transport and session selectors | `00 01` both | [`crates/mms-proto/src/assoc/config.rs:54-59`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/config.rs#L54-L59) |
| Presentation selector | `00 00 00 01` both | [`crates/mms-proto/src/assoc/config.rs:56-57`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/config.rs#L56-L57) |
| Session | Version 2. Sends and reads the long length form | [`crates/mms-proto/src/osi/session.rs:11-23`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/osi/session.rs#L11-L23), [`crates/mms-proto/src/osi/session.rs:81`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/osi/session.rs#L81) |
| Context list | ID 1: `2.2.1.0.1`. ID 3: `1.0.9506.2.1`. Transfer syntax `2.1.1` | [`crates/mms-proto/src/osi/presentation.rs:45-54`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/osi/presentation.rs#L45-L54) |
| Application context | `1.0.9506.2.3`. The server requires it | [`crates/mms-proto/src/osi/acse.rs:78`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/osi/acse.rs#L78), [`crates/mms-proto/src/assoc/state.rs:469-471`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L469-L471) |
| AP title and AE qualifier | None | [`crates/mms-proto/src/assoc/config.rs:60-63`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/config.rs#L60-L63) |
| Local detail | 65000. Server takes the smaller value | [`crates/mms-proto/src/mms/initiate.rs:47`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/initiate.rs#L47) |
| Outstanding services | 10 and 10. Server takes the smaller value | [`crates/mms-proto/src/mms/initiate.rs:49`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/initiate.rs#L49), [`crates/mms-proto/src/assoc/state.rs:722-742`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L722-L742) |
| Nesting level | 5. Server takes the smaller value | [`crates/mms-proto/src/mms/initiate.rs:51`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/initiate.rs#L51) |
| Version | 1 | [`crates/mms-proto/src/mms/initiate.rs:53`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/initiate.rs#L53) |
| Parameter CBB | `f1 00`, 11 bits. Server sends its own value | [`crates/mms-proto/src/mms/initiate.rs:57-59`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/initiate.rs#L57-L59) |
| Services supported | `ee 1c 00 00 04 08 00 00 79 ef 18`. Server sends its own value | [`crates/mms-proto/src/mms/initiate.rs:62-66`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/mms/initiate.rs#L62-L66) |
| Timeouts | Setup 10 s, release 10 s, request 10 s | [`crates/mms-proto/src/assoc/config.rs:65-66`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/config.rs#L65-L66), [`crates/tase2/src/client.rs:24`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/src/client.rs#L24) |

### Defects and limits

- A release is the MMS Conclude only. Both sides then close, with no FINISH and no RLRQ ([`crates/mms-proto/src/assoc/state.rs:284-296`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L284-L296), [`crates/mms-proto/src/assoc/state.rs:619-626`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L619-L626)).
- So a release request that our client sends after Conclude gets no answer.
- A received FINISH closes the association with no DISCONNECT ([`crates/mms-proto/src/assoc/state.rs:560-569`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L560-L569)).
- A local abort sends no bytes ([`crates/mms-proto/src/assoc/state.rs:298-304`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L298-L304)).
- Identify, GetVariableAccessAttributes, and each other unsupported service get a confirmed error, class `others`, code 0 ([`crates/tase2/src/serve.rs:426-447`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/src/serve.rs#L426-L447)).
- The server advertises services that it does not have, because it sends the fixed string above.
- An MMS PDU that fails to decode closes the association ([`crates/mms-proto/src/assoc/state.rs:586-589`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/assoc/state.rs#L586-L589)).
- A name list page holds 100 names at most ([`crates/tase2/src/serve.rs:72-74`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/src/serve.rs#L72-L74)). The 75 points fit in one page, so this server cannot test `moreFollows`.

### Earlier claims checked

- Confirmed: release and abort behavior, the Initiate defaults, the selectors, and the missing services.
- Corrected: ports 102 and 3782 are library defaults. The test daemons use 10502.
- Corrected: the declared minimum of Rust 1.83 cannot build the committed lock file.
- Added: the CI job for the minimum version, which note 08 names, failed at the pin.

The repository has an interop image that runs `mms_utility` from `libiec61850` `v1.6.1` against `tase2-server`.
See [`crates/tase2-test-tools/interop/Dockerfile:23-43`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/interop/Dockerfile#L23-L43) and [`crates/tase2-test-tools/tests/specs/test_12_libiec61850_interop.sh:1-20`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/tests/specs/test_12_libiec61850_interop.sh#L1-L20).

### TLS

The library has a `tls` feature, with port 3782 as the TLS default ([`crates/tase2/src/transport.rs:78`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2/src/transport.rs#L78)).
The two test daemons support TCP only ([`crates/tase2-test-tools/src/transport.rs:1-4`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/tase2-test-tools/src/transport.rs#L1-L4)). A TLS test needs a harness.

## Proposal for the test setup

Use one image for each peer, built in two stages. The first stage compiles. The second stage holds only the programs.
Pin each base image by digest. Use a `debian:trixie-slim` run stage for each peer.
Fetch each peer by full commit SHA, and fail the build if the checked-out SHA differs.

| Item | `libiec61850` | `rusty-iccp` | `telcon-tase2` |
|---|---|---|---|
| Build base | `debian:trixie-slim` | Official `rust` image, trixie, our pinned version | Same as `rusty-iccp` |
| Packages | `build-essential`, `cmake`, `git`, `ca-certificates` | `git`, `ca-certificates` | `git`, `ca-certificates` |
| Build | The CMake commands above | Cargo build of our harness, with `--locked` | Cargo build of the two binaries, with `--locked` |
| Server entry | `stdbuf -oL server_example_basic_io 10102` | Harness, server mode, port argument | `tase2-server daemon --addr 0.0.0.0:10502` |
| Client entry | `mms_utility -h <host> -p <port> -i -d` | Harness, client mode | `tase2-client daemon --addr <IP>:<port>`, then subcommands |
| Stop | SIGINT | As the harness defines | `shutdown` subcommand, with an init process |
| Image size, guess | 80 to 120 MB | 80 to 100 MB | 80 to 100 MB |
| Build time, guess | 1 to 3 minutes | 2 to 4 minutes | 2 to 4 minutes |

The sizes and times are guesses for a 4-core x86-64 machine. Nothing was measured.

Downloads during an image build:

| Download | URL host | Images |
|---|---|---|
| Base images | `registry-1.docker.io` | All |
| Debian packages | `deb.debian.org` (use `snapshot.debian.org` to fix the versions) | All |
| Peer source | `github.com` | All |
| Crate index and crates | `index.crates.io`, `static.crates.io` | `rusty-iccp`, `telcon-tase2` |
| mbedtls archive, TLS milestone only | `github.com` (`Mbed-TLS/mbedtls`) | `libiec61850` |

Add the `libiec61850` client harness to the `libiec61850` image. It compiles against the library in the first stage.

Settings that work with all three servers, from the source:

- TPDU size of 2048 or less, or no TPDU size parameter.
- Session version 2 only, and SPDU lengths of 254 or less toward `libiec61850`.
- Exactly two presentation contexts, ACSE with ID 1 and MMS with ID 3.
- Application context `1.0.9506.2.3`.
- A timeout on each peer call.

## Open questions

Only a trial build or a trial run can answer these.

1. Does `libiec61850` at the pin build with the compiler of Debian trixie?
2. Does `mms_utility` exit at the pin, and does it hang at `5213a28`?
3. Is the output of the basic I/O server buffered in a pipe, and does `stdbuf` correct that?
4. What are the real name list sizes of the basic I/O server, and does a small local detail give `moreFollows`?
5. Does the `libiec61850` client send its release without an error when the peer closes right after the Conclude response?
6. Which newest crate versions does `rusty-iccp` resolve to, and does the workspace build with Rust 1.100?
7. Does the official `rust` image have a trixie tag for Rust 1.100?
8. Does `telcon-tase2` build with `--locked` on Rust 1.100?
9. Do the computed bit strings in this note agree with captured Initiate PDUs?
10. What are the real image sizes and build times?

Two points need a decision of the maintainer, not a trial.
The first is where the harness packages live, outside the Cargo workspace or not.
The second is whether the `libiec61850` pin is this commit or the tag `v1.6.2.1`.
