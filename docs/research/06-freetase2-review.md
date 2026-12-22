# FreeTase2 code review

This note records what the FreeTase2 code shows about ICCP (TASE.2), and what it does not show.

- Repository: <https://github.com/aklira/FreeTase2>
- Commit reviewed: `a503d90` (head of `master`). One removed test comes from commit `b9764d4`.
- License: GPLv3 (`LICENSE`).
- Size: 21 tracked files, about 850 lines of Python.

File references below use the form `path:line` at commit `a503d90`.

## Summary

FreeTase2 is a partial ICCP client in Python. It calls `pyiec61850`, the Python wrapper of libiec61850, for every network operation.

The repository has no server. `tase2/server/server.py` holds a 7-line header and no code.

The client calls three functions that the repository does not define: `MmsConnection_createWisop` (`tase2/client/client.py:197`), `informationReportHandler_create` (`tase2/client/client.py:329`), and `write_dataset` (`tase2/client/client.py:442`). The source of these functions is unconfirmed. They are probably local additions to the `pyiec61850` wrapper.

The code is a source of names and association parameters. It is not a reliable source of type layouts, and it cannot serve as a test peer without more work.

## Coverage by conformance block

| Block | README claim | Code that exists |
|---|---|---|
| 1, basic services | Supported on first release | Association setup, Bilateral Table check, version and feature reads, data set definition, transfer set enable |
| 2, report by exception | Supported on first release | Only the condition flags that the client writes to a transfer set |
| 4, information messages | Supported on first release | None |
| 5, device control | Supported on first release | One test that writes an integer to a control point (`tests/test_sendcmd.py:44-54`) |

Most methods of the object classes are stubs. Examples are `Association.associate` (`tase2/common/iccpcommon.py:77-84`) and the start, stop, and report methods of `DSTransferSet` (`tase2/common/iccpcommon.py:243-270`).

The tests are scripts without assertions. Each test needs a live ICCP server.

## Protocol facts in the code

### Names and scopes

| Name | Scope | How the code treats it |
|---|---|---|
| `Bilateral_Table_ID` | Domain | Read as a string and compared with the configured ID (`tase2/client/client.py:382`) |
| `TASE2_Version` | VMD | Read as a structure of two unsigned integers, major and minor (`tase2/client/client.py:390`) |
| `Supported_Features` | VMD | Read as a bit string. Bit index `i` means block `i + 1` (`tase2/client/client.py:401-407`) |
| `Next_DSTransfer_Set` | Domain | Read as a structure. Element 2 is the name of the transfer set (`tase2/client/client.py:310-314`) |
| `Transfer_Set_Name`, `Transfer_Set_Time_Stamp`, `DSConditions_Detected` | Domain | Used only as data set member names (`tests/test_readvalue.py:45-47`) |

The code never uses `Transfer_Report_ACK`. The client does not acknowledge a report.

### Association parameters

The sample configuration (`tests/test_conn_conf.yml`) sets these values for each end:

- AP title, for example `1.2.32.2` (local) and `1.2.3` (remote)
- AE qualifier, for example `1` and `21`
- Transport selector of 2 bytes, session selector of 2 bytes, and presentation selector of 4 bytes
- TCP port 102

The same file names the Bilateral Table ID, the TASE.2 version (`2000-8`), and the domain.

### Sequence that the client follows

1. Connect and compare `Bilateral_Table_ID`, `TASE2_Version`, and `Supported_Features` with the configuration.
2. Define one domain-scoped named variable list for each configured data set.
3. Read `Next_DSTransfer_Set` to get a free transfer set name.
4. Register a handler for information reports.
5. Write the transfer set structure to enable reports.

### DS Transfer Set structure

A removed test (`git show b9764d4:tests/test_write_dataset.py`, lines 35-181) builds the transfer set as an MMS structure of 13 elements:

| Index | MMS type | Value or meaning in the test |
|---|---|---|
| 0 | Structure of an unsigned 8-bit scope, a domain name, and a data set name | Scope `1`, then the two names |
| 1, 2, 3 | Integer | `0` |
| 4 | Integer | Buffer time |
| 5 | Integer | Integrity check time |
| 6 | Bit string of 5 bits | Conditions. Bit 1 for the interval condition, bit 2 for object change |
| 7, 8, 9 | Boolean | `False`. A comment marks index 9 as report by exception |
| 10 | Boolean | Depends on a "buffered" flag |
| 11 | Boolean | `True` |
| 12 | Integer | `0` |

Treat this table as a hint only. Another copy of the same function in the same commit writes `True` to indexes 7, 8, and 9. The bit numbers also disagree with the order of conditions in `schemas/ClassDiagram.pdf`.

## What the code does not show

- The layout of any data value type other than "element 0 is a number, element 1 is a quality bit string" (`tests/test_readvalue.py:60-67`)
- The meaning of any quality bit
- The order of entries in an information report
- Select-before-operate, check-back, or tag handling for device control
- Information messages
- Any server behavior

## Consequences for this project

- FreeTase2 cannot act as the server in a test. A libiec61850 MMS server needs TASE.2 behavior added before it can serve as a peer.
- The association parameters and the client sequence give a first test scenario for Block 1.
- Each type layout must come from another source.
