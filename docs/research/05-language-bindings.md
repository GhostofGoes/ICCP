# Language bindings for a Rust TASE.2 library: Go and Python

This note covers how to give a Rust ICCP (IEC 60870-6, TASE.2) library efficient bindings for Go and for Python. The library has client and server roles, long-lived TCP associations, high-rate asynchronous reports, and control operations with timeouts.

Versions and dates are as of 2026-12-22. The repository pins its Rust development toolchain in [`rust-toolchain.toml`](../../rust-toolchain.toml).

"Unconfirmed" marks a statement that no source establishes. "Inference" marks a conclusion drawn from the sources that no source states. A recommendation is a design judgment.

The names `iccp`, `iccp-bridge`, `iccp-capi`, `iccp-python`, and `iccp-go` are placeholders. The decision record fixes the real names and the layout: two crates, `tase2` and `tase2-ffi` (T12, M13). That layout replaces the one in section 5.1.

The [project decisions](../decisions.md) fix these inputs: cgo is acceptable, the Go module links prebuilt static libraries, and the license is `GPL-3.0-or-later`. Linux x86_64 and aarch64 (glibc and musl), macOS arm64, and Windows are first-class platforms.

## Summary

| Question | Recommendation | Runner-up |
|---|---|---|
| Rust to Python | PyO3 with maturin, directly on the async Rust API | `cffi` over the Go C ABI |
| Rust to Go | cgo over a hand-written C ABI, static libraries, polled batches | `purego` with a shared library |
| One ABI or two bindings | One shared bridge core, then PyO3 and a C ABI as two thin layers | One C ABI for both languages |
| API shape | Pull batches, never call back from Rust threads, bounded queues | Callbacks on a dedicated dispatcher thread |
| Testing and release | One version number, interop tests from built artifacts, OIDC publishing | Independent version for each package |

The data rate does not force an exotic design (inference). [One Go 1.27 measurement](https://github.com/mattn/go-cgo-overhead-benchmark/blob/456855d657e44c34fcf8973684848555838b7c9e/README.md) puts a cgo call at about 22 ns. At 10,000 points each second, one call for each point costs 0.22 ms of CPU time each second. Allocation, object creation, and blocked threads matter more than the raw call cost.

## 1. Rust to Python

### 1.1 Current versions

| Component | Version | Date | Source |
|---|---|---|---|
| PyO3 | 0.30.1 | 2026-10-14 | [releases](https://github.com/PyO3/pyo3/releases/tag/v0.30.1) |
| maturin | 1.17.0 | 2026-12-22 | [releases](https://github.com/PyO3/maturin/releases/tag/v1.17.0) |
| maturin-action | 1.51.0 | 2026-04-09 | [releases](https://github.com/PyO3/maturin-action/releases/tag/v1.51.0) |
| pyo3-async-runtimes | 0.30.0 | 2026-10-15 | [releases](https://github.com/PyO3/pyo3-async-runtimes/releases/tag/v0.30.0) |
| rust-numpy | 0.30.0 | 2026-10-15 | [releases](https://github.com/PyO3/rust-numpy/releases/tag/v0.30.0) |
| UniFFI | 0.33.0 | 2026-11-20 | [changelog](https://github.com/mozilla/uniffi-rs/blob/2e66b4d8e031838acb67b9b3f0c60dab97d9055f/CHANGELOG.md) |
| cffi | 2.1.1 | 2026-08-03 | [PyPI](https://pypi.org/project/cffi/2.1.1/) |

The [PyO3 changelog](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/CHANGELOG.md) lists these changes in 0.30.0. PyO3 dropped Python 3.8, raised the minimum Rust version to 1.85, and added support for Python 3.15.0. Python 3.10 [reached end of life](https://devguide.python.org/versions/) on 2026-10-01. The oldest supported version is therefore 3.11.

### 1.2 Stable ABI and free-threaded builds

- An `abi3` wheel [works on each GIL-enabled CPython](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/building-and-distribution.md) from a chosen minimum version up. The cost is that PyO3 [cannot use optimizations](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/building-and-distribution.md) for one exact version.
- The buffer API is available in the stable ABI [only from Python 3.11](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/building-and-distribution.md).
- Python 3.15 added [`abi3t`, a stable ABI that also loads on free-threaded builds](https://docs.python.org/3.15/whatsnew/3.15.html) (PEP 803). PyO3 [supports it with the `abi3t-py315` feature](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/building-and-distribution.md), and maturin [1.14 and later can build `abi3t` wheels](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/building-and-distribution.md).
- Free-threaded 3.14 [does not support `abi3t`](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/bindings.md). It needs a version-specific `cp314t` wheel.
- One maturin build [selects only one stable ABI family](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/bindings.md). Full coverage needs three builds for each platform: `abi3`, `cp314t`, and `abi3t`.
- `cryptography` already [builds `abi3t-py315` wheels in CI](https://github.com/pyca/cryptography/blob/f8c0d6767bb0963fda9fa8408bd7cf15a4db8dd0/.github/workflows/wheel-builder.yml).

[PEP 779](https://peps.python.org/pep-0779/) made the free-threaded build officially supported but optional in Python 3.14. PyO3 support for it started in 0.23. From 0.28, PyO3 [assumes](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/free-threading.md) that a module is thread-safe. A `#[pyclass]` type [must be `Send` and `Sync`](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/class/thread-safety.md) in PyO3. Without a GIL, concurrent mutable borrows of one object [raise `RuntimeError: Already borrowed`](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/free-threading.md). Use `&self` methods with internal locks or channels (inference).

### 1.3 Sub-interpreters

PyO3 does not support them. A second interpreter that imports the module [gets an `ImportError`](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/src/impl_/pymodule.rs#L125-L170) from PyO3. The [tracking issue](https://github.com/PyO3/pyo3/issues/3451) is open, and a maintainer [wrote on 2026-04-23](https://github.com/PyO3/pyo3/issues/3451) that per-module state still blocks the work. Python 3.14 added [`concurrent.interpreters` and `InterpreterPoolExecutor`](https://docs.python.org/3/whatsnew/3.14.html), so users can meet this limit. Document it.

### 1.4 Releasing the GIL

[`Python::detach`](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/parallelism.md) releases the GIL, or detaches the thread on free-threaded builds. Detach [around each long task and each task that must attach again](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/free-threading.md). This includes connect, control operations, and blocking waits.

Do not detach around very short getters. In a [proof of concept on Python 3.13, macOS arm64](https://github.com/Unleash/yggdrasil-bindings/issues/132) (2026-09), a `ctypes` binding released the GIL on each call. With 8 threads, its p99 latency was 729,500 ns, against 1,333 ns for PyO3 that held the GIL. The same test also moved from JSON to direct conversion, so it does not isolate either effect.

### 1.5 asyncio

Two options exist.

- PyO3 `async fn` needs the [`experimental-async` feature, and the guide says it is still in active development](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/async-await.md). Its `CancelHandle` [receives cancellation from Python](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/async-await.md).
- [`pyo3-async-runtimes`](https://github.com/PyO3/pyo3-async-runtimes/blob/137f180df167987b27537c4ded024c1c68b65175/CHANGELOG.md) is the successor of `pyo3-asyncio`. It runs a `tokio` runtime and returns `asyncio` futures with `future_into_py`. If Python cancels the `asyncio` future, [the Rust future is cancelled](https://github.com/PyO3/pyo3-async-runtimes/blob/137f180df167987b27537c4ded024c1c68b65175/src/generic.rs) too. Its stream conversion from Python to Rust is [behind the `unstable-streams` feature](https://github.com/PyO3/pyo3-async-runtimes/blob/137f180df167987b27537c4ded024c1c68b65175/src/generic.rs).

`pyo3-async-runtimes` has two open defects that apply to long-lived connections:

- Result delivery can [crash the process during interpreter shutdown](https://github.com/PyO3/pyo3-async-runtimes/issues/93).
- Cancellation can [call a closed `asyncio` loop](https://github.com/PyO3/pyo3-async-runtimes/issues/90).

It also [targets `asyncio`, and `trio` and `anyio` are an open request](https://github.com/PyO3/pyo3-async-runtimes/issues/88) upstream. The Temporal Python SDK [uses `pyo3-async-runtimes`](https://github.com/temporalio/sdk-python/blob/187d84024210036ec5e7b0ad3f0ecaca2c1a6c59/temporalio/bridge/Cargo.toml). It also [wraps `future_into_py`](https://github.com/temporalio/sdk-python/blob/187d84024210036ec5e7b0ad3f0ecaca2c1a6c59/temporalio/bridge/src/runtime.rs) in its own runtime type.

A dropped Rust future must not leave a half-written PDU on the wire. `write_all` is [not cancellation-safe](https://docs.rs/tokio/latest/tokio/macro.select.html#cancellation-safety) in `tokio`. Let one actor task own each socket, and let each public future only send a command and await the answer (inference).

### 1.6 Incoming reports

PyO3 has no ready-made Rust-to-Python stream type in these sources. Write `__aiter__` and `__anext__` by hand, and let `__anext__` return `future_into_py` over a channel receive (inference). Return a batch for each step, not one point.

For callbacks, a Rust thread must attach to the interpreter and then call the Python object. Temporal [does this with `Python::attach`](https://github.com/temporalio/sdk-python/blob/187d84024210036ec5e7b0ad3f0ecaca2c1a6c59/temporalio/bridge/src/runtime.rs) for log forwarding. To reach an event loop from another thread, only [`loop.call_soon_threadsafe`](https://docs.python.org/3.15/library/asyncio-eventloop.html#asyncio.loop.call_soon_threadsafe) is safe. A file-descriptor wakeup with `add_reader` is not portable, because the default Windows loop does [not support](https://docs.python.org/3.15/library/asyncio-platforms.html) it.

### 1.7 Bulk data without copies

- The [buffer protocol](https://docs.python.org/3.15/c-api/buffer.html) gives a consumer direct access to memory that another object owns.
- rust-numpy [`into_pyarray` moves a `Vec` into a NumPy array](https://github.com/PyO3/rust-numpy/blob/99c09ae71ba5f111527091fbca834bb646e4196e/src/convert.rs) without a copy. Version 0.30.0 [supports `abi3t`](https://github.com/PyO3/rust-numpy/blob/99c09ae71ba5f111527091fbca834bb646e4196e/CHANGELOG.md).
- The [Arrow PyCapsule Interface](https://arrow.apache.org/docs/format/CDataInterface/PyCapsuleInterface.html) passes Arrow data between libraries without a PyArrow dependency. [`pyo3-arrow`](https://docs.rs/pyo3-arrow/latest/pyo3_arrow/) 0.21.0 implements zero-copy conversion and can return `arro3`, `pyarrow`, or `nanoarrow` objects.

At thousands of points each second, ordinary Python objects are probably fast enough (unconfirmed, benchmark it). A columnar batch with one array for each field is the cheap second path: ids, values, quality, and time stamps.

### 1.8 Type stubs

A pure Rust maturin project can hold a `<module>.pyi` file in its root. In that case, maturin [adds it and `py.typed`](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/project_layout.md) to the wheel. A mixed Rust and Python project must [add `py.typed`](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/project_layout.md) itself. PyO3 can generate stubs with `maturin generate-stubs`, but the [stub guide](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/type-stub.md) calls this work in progress. `pydantic-core` [checks its stubs](https://github.com/pydantic/pydantic/blob/729133cc5fd22cabf83878472119791c7b6830ca/pydantic-core/Makefile) with `mypy.stubtest`.

### 1.9 Wheels, publishing, and source distributions

- maturin supports [`manylinux2014` and later, and `musllinux_1_1` and later](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/platform_support.md). Rust [needs at least glibc 2.17](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/distribution.md).
- `maturin-action` [runs Linux builds in manylinux containers and cross-compiles](https://github.com/PyO3/maturin-action/blob/ee18b748b1295d834bc658080808ed5696d7d808/README.md) for many architectures. With `--find-interpreter`, it [also builds free-threaded wheels](https://github.com/PyO3/maturin-action/blob/ee18b748b1295d834bc658080808ed5696d7d808/README.md).
- A `universal2` wheel is possible with [`ARCHFLAGS`](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/environment-variables.md). The project needs only macOS arm64.
- `maturin generate-ci github` [writes a starting workflow](https://github.com/PyO3/maturin-action/blob/ee18b748b1295d834bc658080808ed5696d7d808/README.md).
- [PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/) replaces API tokens with an OIDC exchange. The minted token is valid for 15 minutes. maturin [can generate a workflow that uses it](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/distribution.md).
- PyPI [limits each file to 100 MB and each project to 10 GB](https://docs.pypi.org/project-management/storage-limits/) by default.
- A source distribution [contains the same files](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/distribution.md) as `cargo package`. If a platform has no wheel and no `cargo`, the maturin build backend [installs a temporary Rust toolchain](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/maturin/__init__.py) at build time. The backend gets that toolchain through [`puccinialin`](https://pypi.org/project/puccinialin/), a package on PyPI. The variable `MATURIN_NO_INSTALL_RUST` [turns off](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/environment-variables.md) this install. The build still needs network access and a C linker (inference).

### 1.10 Alternatives

| Option | For | Against |
|---|---|---|
| UniFFI | maturin [supports it, and the wheel works on each Python version and on PyPy](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/bindings.md). One definition can also give Go code. | The Python code [uses `ctypes`](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/bindings.md). Compound values are [serialized into a `RustBuffer`](https://github.com/mozilla/uniffi-rs/blob/2e66b4d8e031838acb67b9b3f0c60dab97d9055f/docs/manual/src/internals/lifting_and_lowering.md). UniFFI [has no direct cancellation support](https://github.com/mozilla/uniffi-rs/blob/2e66b4d8e031838acb67b9b3f0c60dab97d9055f/docs/manual/src/futures.md). |
| `cffi` over a C ABI | Shares the Go ABI. maturin [says the wheels work on each Python version](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/bindings.md). cffi [supports free-threading since 2.0 and `abi3t` since 2.1](https://cffi.readthedocs.io/en/stable/whatsnew.html). | A hand-written Python layer for errors and `asyncio`. [API mode is faster than ABI mode](https://cffi.readthedocs.io/en/stable/overview.html), but API mode compiles a C module. |
| `ctypes` over a C ABI | Standard library only. `CDLL` [releases the GIL around each call](https://docs.python.org/3.15/library/ctypes.html). | Each callback from a foreign thread [creates a new dummy Python thread](https://docs.python.org/3.15/library/ctypes.html). Signatures are written by hand with no compile-time check. |

`wasmtime-py` is a large example of [`ctypes` over a Rust C API](https://github.com/bytecodealliance/wasmtime-py/blob/3cb3f1563be7dc572aa4b27152c5c2f92244358a/wasmtime/_ffi.py) in Python. No published benchmark that compares PyO3, UniFFI, `cffi`, and `ctypes` call overhead was found (unconfirmed).

### Recommendation

Use PyO3 0.30 with maturin, bound directly to the async Rust API through `pyo3-async-runtimes`. It gives native exceptions, `asyncio` cancellation, free-threading support, and zero-copy arrays.

Set Python 3.11 as the minimum. Build `cp311-abi3`, `cp314-cp314t`, and `cp315-abi3t` wheels. Build them for manylinux and musllinux on x86_64 and aarch64, for macOS arm64, and for Windows x86_64. Also publish a source distribution.

[Decision G21](../decisions.md) sets the minimum to Python 3.12. The stable ABI wheel is then `cp312-abi3`.

The runner-up is `cffi` over the Go C ABI. It removes the second binding layer, but the Python layer must rebuild `asyncio` integration by hand.

## 2. Rust to Go

### 2.1 cgo over a C ABI

#### Call cost

| Path | Cost | Conditions | Source |
|---|---|---|---|
| Go to C | 43.69 ns to 35.83 ns | linux/amd64, AMD EPYC 7B13, one runtime change in Go 1.26 | [commit 7244e92](https://github.com/golang/go/commit/7244e9221ff2) |
| Go to C | 34.62 ns to 30.55 ns | same machine, a later change in Go 1.26 | [commit 8683bb8](https://github.com/golang/go/commit/8683bb846dfc) |
| Go to C | 31.93 ns (1.25.14), 22.20 ns (1.26.11), 21.66 ns (1.27.4) | Ryzen 7 7735HS, WSL2, third-party benchmark | [mattn](https://github.com/mattn/go-cgo-overhead-benchmark/blob/456855d657e44c34fcf8973684848555838b7c9e/README.md) |
| Go to C | 23 ns Windows, 19 ns Linux | Ryzen 9 7950X3D, third-party report | [cog issue](https://github.com/dvoyni/cog/issues/1175) |
| C thread to Go | about 100 to 200 ns after the first call, was 1 to 3 µs | Unix, Go 1.21 | [Go 1.21 notes](https://go.dev/doc/go1.21) |

#### Changes from Go 1.21 to 1.27

| Release | Change |
|---|---|
| 1.21 | [Setup for calls from C threads now persists on Unix, and `runtime.Pinner` was added](https://go.dev/doc/go1.21) |
| 1.23 | [Range-over-function iterators](https://go.dev/doc/go1.23), useful for the report API |
| 1.24 | [`#cgo noescape` and `#cgo nocallback`, and `runtime.AddCleanup`](https://go.dev/doc/go1.24) |
| 1.25 | [`GOMAXPROCS` now follows cgroup CPU limits](https://go.dev/doc/go1.25) |
| 1.26 | [Baseline cgo call overhead reduced by about 30%](https://go.dev/doc/go1.26) |
| 1.27 | [Requires macOS 13 or later](https://go.dev/doc/go1.27), and the notes list no change to cgo call cost |

Go [1.27.5 and 1.26.12 are dated 2026-12-08](https://go.dev/doc/devel/release). Go supports each release until two newer major releases exist.

#### Pointer rules

The [cgo documentation](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/cmd/cgo/doc.go) states these rules:

- Go memory that C can reach must stay pinned while C has access. A pointer argument is pinned for the duration of the call.
- Go memory passed to C must not contain pointers to unpinned Go memory.
- C must not keep a Go pointer after the call unless [`runtime.Pinner`](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/runtime/pinner.go) pins the memory.
- [`cgo.Handle`](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/runtime/cgo/handle.go) passes a Go value through C as an integer. The code must call `Delete`.

A caller-allocated buffer of plain records satisfies these rules with no `Pinner` (inference).

#### Callbacks from Rust threads

A Rust thread can call an exported Go function. On Unix, Go [keeps the per-thread setup](https://go.dev/doc/go1.21) between calls. The Go function runs on the Rust thread, so a slow handler stalls a `tokio` worker (inference). A file with `//export` also has [restrictions on its C preamble](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/cmd/cgo/doc.go). Do not call Go from Rust in this library.

#### No cgo call for each data point

| Method | How it works | Trade-off |
|---|---|---|
| Batch drain | Go passes a `[]Record` buffer, and Rust fills it | One call for each batch, the simplest option |
| Ready set | One goroutine blocks in `events_wait` for the runtime, then drains each ready association | One blocked OS thread for each runtime, portable to Windows |
| Blocking drain | One goroutine for each association blocks in Rust | One OS thread for each idle association |
| Descriptor wakeup | Rust writes to a pipe, and Go wraps it with [`os.NewFile`](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/os/file.go#L118-L133) and the netpoller | No blocked thread, and needs a second path on Windows |
| Shared ring | Rust writes a lock-free ring that Go reads | No call in the fast path, and `unsafe` code with a memory-model contract on both sides |

The Go runtime [does not limit](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/runtime/extern.go#L237-L241) threads that block in system calls. The [default limit for all threads is 10,000](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/runtime/debug/garbage.go), and cgo calls count toward it.

#### Build effects

- Cross-compilation. When cross-compiling, [cgo is disabled by default](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/cmd/cgo/doc.go). A user must set `CGO_ENABLED=1` and give a C compiler for the target.
- `CGO_ENABLED=0`. The package cannot use the Rust library. Add a stub file that fails with a clear message (inference). [Cavalry does this for unsupported platforms](https://github.com/appshapes/cavalry/pull/431).
- musl. cgo build constraints do not detect musl. `confluent-kafka-go` ships [separate musl archives](https://github.com/confluentinc/confluent-kafka-go/blob/d98c143236c40ec94c8fb81407fe0d383861a0eb/kafka/build_musl_linux_amd64.go) for this. The user selects them with the [`-tags musl`](https://github.com/confluentinc/confluent-kafka-go/blob/d98c143236c40ec94c8fb81407fe0d383861a0eb/README.md) option. A static binary also needs external linking flags (see [`cmd/link`](https://pkg.go.dev/cmd/link)).
- Windows. cgo uses a MinGW-style toolchain. `wasmtime` ships [MinGW libraries](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/ci/download-wasmtime.py) for it. `x86_64-pc-windows-gnu` is [Tier 1](https://doc.rust-lang.org/rustc/platform-support.html), and the `gnullvm` targets, including arm64, are Tier 2.
- System libraries. A Rust `staticlib` needs its system libraries [listed by hand](https://doc.rust-lang.org/reference/linkage.html). `--print=native-static-libs` prints them.
- Two Rust libraries in one program. Multiple Rust `staticlib` files [are likely to conflict](https://doc.rust-lang.org/reference/linkage.html) with each other. A user who links a second Rust-based cgo module can meet link errors. No Go-side fix has a supporting source.
- Panics. A panic that reaches an `extern "C"` boundary [aborts the process](https://doc.rust-lang.org/reference/items/functions.html#unwinding). Catch panics at each exported function, and build with `panic=unwind`.
- Signals. Foreign code that installs a signal handler [must use `SA_ONSTACK` and forward signals](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/os/signal/doc.go). Recommendation: the library installs no signal handler.
- Race detector. `-race` [needs cgo](https://go.dev/doc/articles/race_detector). It instruments Go code only, so it does not see memory accesses inside Rust (inference). The runtime [adds a synchronization edge at each cgo call](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/runtime/cgocall.go), which can hide a real race (inference). Rust ThreadSanitizer is [a separate unstable feature](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html). A combined Go and Rust race build is unconfirmed.
- Scheduling. A long blocking cgo call holds an OS thread. Keep every call short except the one wait call.

### 2.2 UniFFI with a Go backend

[`uniffi-bindgen-go`](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/README.md) from NordSecurity is at [v0.7.1+v0.31.0 (2026-04-16)](https://github.com/NordSecurity/uniffi-bindgen-go/releases/tag/v0.7.1%2Bv0.31.0).

- It targets UniFFI 0.31.0, while UniFFI is at 0.33.0. [Support for 0.32 is an open issue](https://github.com/NordSecurity/uniffi-bindgen-go/issues/96).
- Its [README](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/README.md) calls the project young and warns that generated code can change. It needs Go 1.19 and leaves [library linking to the user](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/README.md).
- It supports [async functions and callback interfaces](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/CHANGELOG.md) in Go. For each async call, the [generated code](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/bindgen/templates/Async.go) creates a channel and a `cgo.Handle`, and Rust calls back into Go. The template has no `context.Context` path.
- An open issue reports [extra buffer copies](https://github.com/NordSecurity/uniffi-bindgen-go/issues/101).
- An open issue reports [crashes with `invalid pointer found on stack`](https://github.com/NordSecurity/uniffi-bindgen-go/issues/83) with a foreign callback, mainly on Windows.

No published overhead figure was found (unconfirmed).

### 2.3 Routes without cgo

#### `purego`

[`purego`](https://github.com/ebitengine/purego/blob/3285936baefd47c19d8189973c7cb0349c6a77e4/README.md) v0.11.3 (2026-11-03) loads a shared library at run time and works with `CGO_ENABLED=0`. Its README calls it beta software.

| Measure | Value | Source |
|---|---|---|
| `SyscallN` / `RegisterFunc` / cgo, Windows | 27 ns / 200 ns, 5 allocations / 23 ns | [cog](https://github.com/dvoyni/cog/issues/1175), third party |
| `SyscallN` / `RegisterFunc` / cgo, Linux | 51 ns / 162 ns, 3 allocations / 19 ns | same |
| `SyscallN` / `RegisterFunc` / cgo, macOS | 46 ns / 149 ns, 4 to 6 allocations / 22.5 ns | [go-gui, 2026-10-25](https://github.com/go-gui-org/go-gui/pull/1162), third party |

Limits:

- A process can create [at most 2000 callbacks, and their memory is never freed](https://github.com/ebitengine/purego/blob/3285936baefd47c19d8189973c7cb0349c6a77e4/syscall_unix.go).
- On Linux without cgo, the binary [imports `dlopen` from `libdl.so.2`](https://github.com/ebitengine/purego/blob/3285936baefd47c19d8189973c7cb0349c6a77e4/dlfcn_nocgo_linux.go). A maintainer states that [a fully static binary is not possible](https://github.com/ebitengine/purego/issues/132).
- The library must ship as a separate shared file, or be embedded and written to disk at run time (inference).
- The Go compiler does not check the signatures against a C header (inference).

#### WebAssembly in `wazero`

[`wazero`](https://github.com/wazero/wazero/blob/403749ff39e0dfbbee107d16f784595c16dfcae2/README.md) v1.12.0 (2026-05-29) is pure Go. It compiles on amd64 and arm64 and interprets elsewhere.

- On a libsodium suite, `wazero` 1.12.0 was [4.72 times slower](https://00f.net/2026/06/23/webassembly-runtimes-2026/) than native code, and Wasmtime was 2.41 times slower. Frank Denis reported this on 2026-06-23 with a Ryzen AI 9 HX 470.
- Its WASI preview 1 implementation [accepts connections](https://github.com/wazero/wazero/blob/403749ff39e0dfbbee107d16f784595c16dfcae2/imports/wasi_snapshot_preview1/sock.go) on [listeners that the host opens](https://github.com/wazero/wazero/blob/403749ff39e0dfbbee107d16f784595c16dfcae2/experimental/sock/sock.go). The sources show no outbound connect. `tokio` also states that [`wasm32-wasip1` cannot create sockets](https://docs.rs/tokio/latest/tokio/#wasm-support).
- WASI preview 2 support is [closed as not planned](https://github.com/wazero/wazero/issues/2289).
- Thread instructions are [experimental](https://github.com/wazero/wazero/blob/403749ff39e0dfbbee107d16f784595c16dfcae2/experimental/features.go). A host function to spawn WASI threads was not found in the repository.

A Wasm route therefore needs a sans-I/O protocol core, with Go doing all socket work (inference). `ncruces/go-sqlite3` takes another path and [translates a Wasm build into Go source](https://github.com/ncruces/go-sqlite3/blob/5bc5802dc411d31b84ec8f72360cf762367d1e32/README.md). That path is unconfirmed for Rust.

#### Sidecar process

The Go program starts a Rust daemon and talks over gRPC or a Unix socket. HashiCorp's [`go-plugin`](https://github.com/hashicorp/go-plugin/blob/415e29b9562b51ba63782ecbd719927b022c43eb/README.md) is a proven form of this pattern.

- A [2021 test](https://www.mpi-hd.mpg.de/personalhomes/fwerner/research/2021/09/grpc-for-ipc/) of C++ gRPC 1.40 over Unix sockets measured median unary latency. It was 116 µs on separate cores and 167 µs on one core. No current Go figure was found.
- Streams of report batches reduce the cost for each point (inference).
- `go get` cannot install the daemon (inference). The project must ship it, supervise it, secure its socket, and version its protocol.
- A sidecar changes the license analysis, see section 2.5.

### 2.4 Distribution of native libraries

`go get` runs no build step, so the module must hold source that cgo can compile or prebuilt libraries. `mattn/go-sqlite3` ships [C source that cgo compiles](https://github.com/mattn/go-sqlite3/blob/a75ed3e5ac3095c864be3f9b7c4ef279bba4c734/README.md). A Rust library cannot do this, so it ships archives.

| Project | Layout | Size | Source |
|---|---|---|---|
| `wasmtime-go` | All platforms in one module, with archives committed on release tags | v51.0.0: archives of 39 to 73 MB, module zip 72,299,865 bytes | [README](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/README.md), [proxy zip](https://proxy.golang.org/github.com/bytecodealliance/wasmtime-go/v51/@v/v51.0.0.zip) |
| `duckdb-go-bindings` | One module for each platform, served by a [self-hosted module proxy](https://go.duckdb.org/libduckdb/linux-amd64?go-get=1), and Go files [blank-import them](https://github.com/duckdb/duckdb-go-bindings/blob/19f8a1ff8f0d73555e3fd4af17e35ae20dde1b59/prebuilt_linux_amd64.go) | linux-amd64 zip 32,541,616 bytes | [README](https://github.com/duckdb/duckdb-go-bindings/blob/19f8a1ff8f0d73555e3fd4af17e35ae20dde1b59/README.md), [go.mod](https://github.com/duckdb/duckdb-go-bindings/blob/19f8a1ff8f0d73555e3fd4af17e35ae20dde1b59/go.mod) |
| `confluent-kafka-go` | All platforms in one module, [glibc and musl](https://github.com/confluentinc/confluent-kafka-go/blob/d98c143236c40ec94c8fb81407fe0d383861a0eb/README.md) | archives of 16 to 22 MB, v2.16.1 zip 52,363,308 bytes | [musl link file](https://github.com/confluentinc/confluent-kafka-go/blob/d98c143236c40ec94c8fb81407fe0d383861a0eb/kafka/build_musl_linux_amd64.go), [proxy zip](https://proxy.golang.org/github.com/confluentinc/confluent-kafka-go/v2/@v/v2.16.1.zip) |
| `go-libsql` | Archives in `lib/<os>_<arch>` in the main branch | archives of 35 to 54 MB | [link flags](https://github.com/tursodatabase/go-libsql/blob/3051e37e6e04f2dd1709fa62b1c7c29b49caac40/libsql.go) |
| `automerge-go` | Archives in `deps/`, with a [Go file that keeps them in vendored builds](https://github.com/automerge/automerge-go/blob/6fb4f2d0824411287925acfc0232948b46d899f8/deps/deps.go) | 1.8 to 2.8 MB | [deps](https://github.com/automerge/automerge-go/blob/6fb4f2d0824411287925acfc0232948b46d899f8/deps/deps.go) |
| `daulet/tokenizers` | No `go get` alone: the user [downloads a release archive and sets linker flags](https://github.com/daulet/tokenizers/blob/f678a7768d5479d9d5a5161c4fc45c8a5ba46146/README.md) | 14 MB compressed | [binding](https://github.com/daulet/tokenizers/blob/f678a7768d5479d9d5a5161c4fc45c8a5ba46146/tokenizer.go) |
| `rustls-ffi` in Go | No established Go binding was found | | GitHub repository and code search |
| `lol-html` (Cloudflare) | Cloudflare ships a [C API, and the Go binding is from a third party](https://github.com/cloudflare/lol-html/blob/688644c3a38bf3a75ee0414860918c861938a363/README.md) | | [README](https://github.com/cloudflare/lol-html/blob/688644c3a38bf3a75ee0414860918c861938a363/README.md) |
| Dropbox | No relevant Go project was studied (unconfirmed) | | |

Limits that shape the layout:

- A module zip and its uncompressed content [must each be at most 500 MiB](https://go.dev/ref/mod#zip-path-size-constraints) ([code](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/cmd/vendor/golang.org/x/mod/zip/zip.go#L68-L80)). Symbolic links and `vendor` directories are left out.
- GitHub [warns above 50 MiB and blocks files above 100 MiB](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github).
- `go mod vendor` [drops directories with no Go files](https://github.com/golang/go/issues/26366). `wasmtime-go` [adds a Go file and a blank import for each one](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/includebuild.go) and [tests vendoring](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/ci/test-vendoring.sh).
- One project [reports](https://github.com/moq-dev/moq/pull/5853) that its mirror repository reached 610 MB after 35 releases. It also reports that the Go module proxy does not serve Git LFS objects. Its prototype put each platform in a nested module. A build then downloaded 16 MiB instead of 61 MiB, and vendoring worked. `go get` and `go mod download` still fetched all platforms.

A layout that fits the project platforms:

```text
iccp-go/                      module github.com/<owner>/iccp-go
  client.go  server.go
  include/iccp.h  include/include.go
  link_linux_amd64.go         //go:build linux && amd64 && !musl
                              import _ ".../iccp-go/lib/linux_amd64"
  link_linux_amd64_musl.go    //go:build linux && amd64 && musl
  ...
  nocgo.go                    //go:build !cgo
  lib/linux_amd64/            go.mod, lib.go, libiccp.a
```

Each `lib.go` holds the link line for its platform:

```go
// #cgo LDFLAGS: ${SRCDIR}/libiccp.a -lm -ldl -lpthread
import "C"
```

The real system libraries come from `--print=native-static-libs`. cgo [replaces `${SRCDIR}` with the source directory](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/cmd/cgo/doc.go). A full archive path, as in [`confluent-kafka-go`](https://github.com/confluentinc/confluent-kafka-go/blob/d98c143236c40ec94c8fb81407fe0d383861a0eb/kafka/build_musl_linux_amd64.go), avoids a search by name. One project reports that [link flag order follows source file names](https://github.com/appshapes/cavalry/pull/431) and can break a static link.

The size of the ICCP archive is unknown. The examples range from 2 to 73 MB.

### 2.5 License duties for a static GPLv3 library

This is a reading of the license text and FSF answers, not legal advice.

- The FSF [linking answer](https://www.gnu.org/licenses/gpl-faq.html#GPLStaticVsDynamic) states that static and dynamic linking both make a combined work. Its [library answer](https://www.gnu.org/licenses/gpl-faq.html#IfLibraryIsGPL) states that the GPL then covers the whole combination. A Go program that imports this module and is distributed must meet GPLv3 as a whole. The same applies to a Python program that is distributed with the extension (inference).
- Under [GPLv3 section 6](https://www.gnu.org/licenses/gpl-3.0.html#section6), a party that conveys object code must also convey the Corresponding Source. Section 6d allows a network server, with clear directions next to the object code. This applies to the `.a` files, the wheels, and the user's binaries.
- Under [GPLv3 section 1](https://www.gnu.org/licenses/gpl-3.0.html#section1), Corresponding Source includes the scripts that control the build. Put the source tag, commit, and build workflow in a notice in each module and wheel (inference).
- Programs that talk over pipes or sockets are [normally separate programs](https://www.gnu.org/licenses/gpl-faq.html#MereAggregation), unless they exchange complex internal structures. A sidecar can therefore differ from a linked library, but the result depends on the protocol.
- Apache-2.0 dependencies are [compatible](https://www.apache.org/licenses/GPL-compatibility.html) with GPLv3. MPL-2.0 code can be [combined with GPL code](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) under conditions. Ship the third-party notices of all linked crates.

The GPL will limit adoption by users of proprietary Go or Python programs (inference). A [section 7 additional permission](https://www.gnu.org/licenses/gpl-faq.html#GPLIncompatibleLibs) is possible only with the consent of all copyright holders.

### Recommendation

Use cgo over a hand-written C ABI, with a `cbindgen` header, static archives, batch drains, and one blocking wait goroutine for each runtime. It matches the project decisions, costs about 20 to 30 ns for each call, and keeps one static binary.

Publish from a separate `iccp-go` repository, with one nested module for each platform and libc. Commit archives only in release commits. The main repository then stays small, a build downloads one archive, and vendoring works.

[Decision E14](../decisions.md) chose a different route. The Go module stays in this repository, and the libraries are GitHub release assets that a fetch command downloads. The `iccp-go` steps in section 5 do not apply to that route.

[Decision J21](../decisions.md) sets the minimum Go version to 1.27. The module can then use each change in the table of section 2.1.

The runner-up is `purego` over the same C ABI. It gives `CGO_ENABLED=0` cross-compilation, but it loses static binaries and `go get` simplicity.

## 3. One C ABI or a native binding for each language

### 3.1 What large projects chose

| Project | Python | Other languages | Source |
|---|---|---|---|
| Polars | PyO3 | Node.js in a [separate repository](https://github.com/pola-rs/nodejs-polars), and no official Go binding was found | [Cargo.toml](https://github.com/pola-rs/polars/blob/a241f8b71c10ec63fda610c945e774bc6896850c/Cargo.toml), [README](https://github.com/pola-rs/polars/blob/a241f8b71c10ec63fda610c945e774bc6896850c/README.md) |
| pydantic-core | PyO3 0.30 | none | [Cargo.toml](https://github.com/pydantic/pydantic/blob/729133cc5fd22cabf83878472119791c7b6830ca/pydantic-core/Cargo.toml) |
| cryptography | PyO3 (`abi3`, `abi3t`), plus `cffi` for some C bindings | none | [Cargo.toml](https://github.com/pyca/cryptography/blob/f8c0d6767bb0963fda9fa8408bd7cf15a4db8dd0/Cargo.toml), [pyproject](https://github.com/pyca/cryptography/blob/f8c0d6767bb0963fda9fa8408bd7cf15a4db8dd0/pyproject.toml) |
| tokenizers | PyO3 | Node.js with `napi-rs`, and Go through a [third party C ABI](https://github.com/daulet/tokenizers/blob/f678a7768d5479d9d5a5161c4fc45c8a5ba46146/tokenizer.go) | [Python](https://github.com/huggingface/tokenizers/blob/4237463b697d294d7dccabf58f8c52ef3e0896a5/bindings/python/Cargo.toml), [Node](https://github.com/huggingface/tokenizers/blob/4237463b697d294d7dccabf58f8c52ef3e0896a5/bindings/node/Cargo.toml) |
| Automerge | [PyO3](https://github.com/automerge/automerge-py/blob/a04de35d2c4631b9206a6026ed5370684c31597e/rust/Cargo.toml) | C API with [`cbindgen`](https://github.com/automerge/automerge/blob/bc2d09ef52672fc7b1453d249c2995e9345ea381/rust/automerge-c/Cargo.toml), and Go [links that C library](https://github.com/automerge/automerge-go/blob/6fb4f2d0824411287925acfc0232948b46d899f8/deps/deps.go) | in the cells |
| Wasmtime | [`ctypes` over the C API](https://github.com/bytecodealliance/wasmtime-py/blob/3cb3f1563be7dc572aa4b27152c5c2f92244358a/wasmtime/_ffi.py) | Go [uses cgo over the same C API](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/ffi.go) | in the cells |
| Temporal core | [PyO3 bridge](https://github.com/temporalio/sdk-python/blob/187d84024210036ec5e7b0ad3f0ecaca2c1a6c59/temporalio/bridge/Cargo.toml) | A [C bridge](https://github.com/temporalio/sdk-rust/blob/6f041e261b3d4882235397861f610311984e81d1/crates/sdk-core-c-bridge/src/worker.rs) exists too. The core is the [base of the TypeScript, Python, .NET, and Ruby SDKs, and the list has no Go SDK](https://github.com/temporalio/sdk-rust/blob/6f041e261b3d4882235397861f610311984e81d1/README.md) | [README](https://github.com/temporalio/sdk-rust/blob/6f041e261b3d4882235397861f610311984e81d1/README.md) |
| Deno | not comparable: it is a consumer that [loads C ABI libraries](https://docs.deno.com/runtime/fundamentals/ffi/) | | |

### 3.2 Comparison

| | One C ABI for both | PyO3 plus C ABI for Go |
|---|---|---|
| Maintenance | One export layer and one header, and each language still needs a hand-written idiomatic layer | Two export layers |
| Python `asyncio`, exceptions, free-threading | Built by hand | From PyO3 and `pyo3-async-runtimes` |
| Python wheel matrix | Small with `cffi` ABI mode or `ctypes` | Three ABI builds for each platform |
| Python call overhead | libffi path in ABI mode | Direct C API calls |
| Drift risk | Low | Controlled by a shared core and shared tests |

The maintenance and performance cells are inference.

### 3.3 The bridge pattern

In the Temporal design, a Rust core owns the `tokio` runtime. The C bridge [spawns each poll](https://github.com/temporalio/sdk-rust/blob/6f041e261b3d4882235397861f610311984e81d1/crates/sdk-core-c-bridge/src/worker.rs) on that runtime and reports completion through a C callback. The Python bridge [returns an `asyncio` future](https://github.com/temporalio/sdk-python/blob/187d84024210036ec5e7b0ad3f0ecaca2c1a6c59/temporalio/bridge/src/worker.rs) from each poll. It also records the process id and [refuses use](https://github.com/temporalio/sdk-python/blob/187d84024210036ec5e7b0ad3f0ecaca2c1a6c59/temporalio/bridge/src/runtime.rs) across a `fork`.

For this library, put four things in a shared `iccp-bridge` crate (design judgment):

- ownership of the runtime,
- the bounded event queue and its overflow policy,
- the fixed record layout,
- the stable error codes.

PyO3 awaits the bridge's async methods. The C ABI adds a completion queue that Go polls. The C ABI must not call into Go.

### Recommendation

Use a shared bridge core with two thin bindings. Python is a first-class target, and PyO3 supplies features that a C ABI cannot. The runner-up is one C ABI for both, as Wasmtime does. If the team cannot maintain two layers, choose it.

## 4. API shape across the boundary

All points in this section are design judgment unless a source is given.

### 4.1 Handles and ownership

- Give out opaque 64-bit ids, not Rust pointers. Look them up in a registry with a generation count. A stale id then returns an error instead of a use after free. UniFFI [also moved to `uint64` handles](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/CHANGELOG.md).
- Each buffer has one owner. Prefer caller-allocated buffers in Go. Pair each Rust allocation with a free function.
- Go: `Close()` is the normal path. [`runtime.AddCleanup`](https://go.dev/doc/go1.24) is only a safety net.
- Python: offer `close()`, `async with`, and `with`.
- Check an ABI version at start. `tokenizers` references a [versioned symbol, so a wrong archive fails at link time](https://github.com/daulet/tokenizers/blob/f678a7768d5479d9d5a5161c4fc45c8a5ba46146/tokenizer.go).

### 4.2 Errors

- The C ABI returns a status code and fills an error record: code, message, and protocol detail such as a TASE.2 or MMS reason.
- Go: `*iccp.Error` carries the code, and sentinel values work with `errors.Is`.
- Python: one `IccpError` base with subclasses, made with [`create_exception!`](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/exception.md) and `From` conversions to the [`PyErr`](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/function/error-handling.md) type. Derive the timeout class from the built-in `TimeoutError`.

### 4.3 Cancellation and timeouts

- Enforce protocol timeouts in Rust.
- Go: each blocking method takes `context.Context`. Start the operation, get an operation id, and register [`context.AfterFunc`](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/context/context.go) to cancel it. cgo cannot interrupt a running C call by itself (inference).
- Python: rely on `future_into_py`, which [cancels the Rust future](https://github.com/PyO3/pyo3-async-runtimes/blob/137f180df167987b27537c4ded024c1c68b65175/src/generic.rs). The actor task still owns the socket.
- A cancel after a control command left the host does not recall it. Return a distinct "outcome unknown" error. Never retry a control automatically.

### 4.4 Delivery of events

| Language | Primary API | Convenience |
|---|---|---|
| Go | `Reports.Next(ctx, buf) (n int, err error)` | `iter.Seq2` over batches, and a channel adapter |
| Python | `async for batch in association.reports()` | a blocking iterator for code without `asyncio` |

Do not offer callbacks on Rust threads. A user can build a callback on top of the iterator.

### 4.5 Backpressure

- Bound each queue. `pyo3-async-runtimes` also [uses a bounded channel in its stream conversion](https://github.com/PyO3/pyo3-async-runtimes/blob/137f180df167987b27537c4ded024c1c68b65175/src/generic.rs).
- Let the user select a policy: keep the latest value for each point, drop the oldest report with a counter, or stop reading the socket.
- Do not make "stop reading" the default. It also delays control responses and keepalives on the same association.
- Report each overflow to the consumer. A silent gap in SCADA data is a defect.
- Some TASE.2 reports can require an acknowledgement (unconfirmed here). Decide whether the library acknowledges at receipt or at delivery.

### 4.6 Thread safety

- All public handles are safe for concurrent use. One event stream has one consumer.
- PyO3 classes are `Send` and `Sync`, with `&self` methods.
- A `fork` after runtime start leaves the child without the runtime threads (inference). Record the process id and fail loudly. Python 3.14 [made `forkserver` the default on Unix other than macOS](https://docs.python.org/3/whatsnew/3.14.html), which reduces the exposure.
- Shut down with a time limit. A `tokio` runtime that is dropped [can wait forever for blocking work](https://docs.rs/tokio/latest/tokio/runtime/struct.Runtime.html).

### Recommendation

Use pull-based batches with bounded queues, opaque ids, and explicit close. The pull model avoids foreign callbacks and makes backpressure visible. The runner-up is callbacks from one dedicated dispatcher thread. It gives lower latency, but a slow handler then needs its own queue and policy.

## 5. Testing, versioning, and release

### 5.1 One repository, three languages

```text
crates/iccp/            protocol library
crates/iccp-bridge/     runtime, queues, records, errors
crates/iccp-capi/       staticlib and cdylib, cbindgen header
crates/iccp-python/     PyO3 module, .pyi stubs
go/                     Go source, published to iccp-go
tests/interop/          shared scenarios and a simulator server
```

Test layers:

1. Rust unit, property, and fuzz tests.
2. Interop tests: the Rust simulator serves, and the Go and Python clients run the same scenario files. Repeat with Go and Python as servers.
3. Go: `-race`, `GODEBUG=cgocheck=1`, and `GOEXPERIMENT=cgocheck2` ([cgo documentation](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/cmd/cgo/doc.go)) in test runs. `wasmtime-go` also [runs tests](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/.github/workflows/main.yml) with `GOGC=1` and forced stack moves. The `-asan` build option [also reports leaked C memory](https://go.dev/doc/go1.25).
4. Python: GIL and free-threaded interpreters, `mypy.stubtest`, and shutdown tests with live associations.
5. ABI: When the committed header is stale, [`cbindgen --verify`](https://github.com/mozilla/cbindgen/blob/2b757a22bab77981e5d414d554db7a5d6109e727/src/main.rs) fails.
6. Artifact tests: install each wheel in a clean container, and build a Go consumer from the packaged module with and without `go mod vendor`. Cavalry [builds from a file proxy before it pushes a tag](https://github.com/appshapes/cavalry/pull/431).

### 5.2 Version alignment

- Use one version number for the crate, the PyPI package, and the Go module.
- maturin can [take the Python version from `Cargo.toml`](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/metadata.md) with `dynamic = ["version"]`, converted to PEP 440.
- A Go module in a subdirectory needs [tags with the subdirectory prefix](https://go.dev/ref/mod#vcs-version). Each nested library module needs its own tag, such as `lib/linux_amd64/v0.3.0`.
- A Go module version is [an immutable snapshot](https://go.dev/ref/mod#vcs-version). Never move a tag.
- Major version 2 needs a [`/v2` path suffix](https://go.dev/ref/mod#vcs-version). Stay on `v0` until the API is stable.
- Publish the library modules first, then the root `iccp-go` module that requires them.

### 5.3 Release automation

[`release-plz`](https://github.com/release-plz/release-plz/blob/0daa0a154c7e78ad8388c53be3e95db8419664b7/README.md) makes changelogs, tags, and releases for Cargo workspaces. [`release-please`](https://github.com/googleapis/release-please/blob/709df69c70609f7125b44a868e6a0298f512f054/README.md) is an alternative that has release types for Rust, Python, and Go.

One tag starts these jobs:

1. Build static archives for each platform.
2. Build wheels and the source distribution with `maturin-action`.
3. Run the artifact tests.
4. Publish crates with [crates.io trusted publishing](https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/). The first release of each crate is manual. The workspace has `publish = false` today.
5. Publish wheels with [PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/).
6. Push the Go release commit and tags to `iccp-go`, with a credential that can write only there.

### Recommendation

Use one version for all packages, interop tests from built artifacts, and OIDC publishing. The runner-up is `release-please` with a version for each package. It allows binding-only patches, but users then need a compatibility table.

[Decision M21](../decisions.md) chose Releasaurus as the release tool. It keeps one version for all packages.

## Conflicts between sources

| Topic | One source | Other source | Closer to the fact |
|---|---|---|---|
| Stable ABI on free-threaded builds | The PyO3 free-threading guide says [no limited API exists](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/free-threading.md) | The PyO3 [build guide](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/guide/src/building-and-distribution.md) and [CPython 3.15](https://docs.python.org/3.15/whatsnew/3.15.html) describe `abi3t` | The build guide and CPython. The other page is stale |
| `wasmtime-go` platforms | The [README](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/README.md) lists x86_64 only | [`ffi.go`](https://github.com/bytecodealliance/wasmtime-go/blob/e52a490e58da6bbba568ec958e05e6d8e6673072/ffi.go) and the v51.0.0 tree include arm64 | The code |
| Python versions in maturin | The [platform page](https://github.com/PyO3/maturin/blob/48df234d62088d9c64739350d87b304c98a3103a/guide/src/platform_support.md) says 3.8 to 3.14 | PyO3 0.30 [dropped 3.8](https://github.com/PyO3/pyo3/blob/e32623c88aca68013e641ea47f052f3b8a9463fe/CHANGELOG.md) and added 3.15 | The changelog |

## Unconfirmed

- A current, same-machine benchmark of PyO3, UniFFI, `cffi`, and `ctypes`.
- A UniFFI Go overhead figure.
- A current Go gRPC latency figure over a Unix socket.
- A combined Go race detector and Rust ThreadSanitizer build.
- A Go-side fix for two Rust static libraries in one program.
- The size of the ICCP static library for each platform.
- Python object creation cost at the target report rate.
- Cross-compilation of the Go consumer with `zig cc` against these archives.
- TASE.2 report acknowledgement rules (outside the scope of this note).

## Not retrieved

- <https://crates.io/docs/trusted-publishing>: the fetch returned only the page title. The Rust blog post is used instead.
- <https://www.gnu.org/licenses/license-list.html>: the server did not answer. The Apache and Mozilla pages are used instead.

## Open questions

1. Is Windows arm64 first-class, or only Windows x86_64? Settled by [decision F11](../decisions.md): Windows x86_64 only.
2. Is macOS x86_64 excluded from wheels and Go archives? Settled by decision F11: macOS arm64 only.
3. Must any user build the Go client with `CGO_ENABLED=0`? A yes changes the runner-up into a requirement.
4. Is a separate `iccp-go` distribution repository acceptable, or must `go get` use the main repository path? Settled by decision E14: the Go module lives in the main repository.
5. Is GPLv3 for all importing programs intended, or is a linking exception or a dual license wanted?
6. What are the target and peak rates: points each second, associations for each process, and latency limit? Decision M1 settles the rate and the associations: 100,000 updates each second for each binding, and 64 associations. The latency limit stays open.
7. Which backpressure policy is the default?
8. Must Python code implement server callbacks, such as approval of a control operation? That needs a request and response path from Rust into Python and Go. Settled by decision G13: optional callbacks exist for control decisions only.
9. Is `trio` or `anyio` support needed, or only `asyncio`?
10. Is a synchronous Python API needed in the first release? Settled by decision N1: the package has a blocking API and an asyncio API.
11. Is PyPy support needed?
12. Which TLS library will the core use? It affects archive size, system link flags, and build tools.

## Sources

| Title | Publisher | Year | URL |
|---|---|---|---|
| PyO3 user guide, changelog, and source | PyO3 project | 2026 | <https://github.com/PyO3/pyo3> |
| maturin guide and source | PyO3 project | 2026 | <https://github.com/PyO3/maturin> |
| maturin-action README | PyO3 project | 2026 | <https://github.com/PyO3/maturin-action> |
| pyo3-async-runtimes source and issues | PyO3 project | 2026 | <https://github.com/PyO3/pyo3-async-runtimes> |
| rust-numpy source and changelog | PyO3 project | 2026 | <https://github.com/PyO3/rust-numpy> |
| pyo3-arrow documentation | docs.rs | 2026 | <https://docs.rs/pyo3-arrow/latest/pyo3_arrow/> |
| Arrow PyCapsule Interface | Apache Arrow | 2026 | <https://arrow.apache.org/docs/format/CDataInterface/PyCapsuleInterface.html> |
| What is new in Python 3.14 and 3.15 | Python Software Foundation | 2026 | <https://docs.python.org/3.15/whatsnew/3.15.html> |
| ctypes, asyncio, and buffer protocol documentation | Python Software Foundation | 2026 | <https://docs.python.org/3.15/library/ctypes.html> |
| PEP 779 | Python Software Foundation | 2025 | <https://peps.python.org/pep-0779/> |
| Status of Python versions | Python developer guide | 2026 | <https://devguide.python.org/versions/> |
| Trusted Publishers and storage limits | PyPI | 2026 | <https://docs.pypi.org/trusted-publishers/> |
| puccinialin | PyPI | 2026 | <https://pypi.org/project/puccinialin/> |
| CFFI documentation | CFFI project | 2026 | <https://cffi.readthedocs.io/en/stable/> |
| UniFFI manual and changelog | Mozilla | 2026 | <https://github.com/mozilla/uniffi-rs> |
| uniffi-bindgen-go | NordSecurity | 2026 | <https://github.com/NordSecurity/uniffi-bindgen-go> |
| cgo documentation and Go source, go1.27.5 | Go project | 2026 | <https://github.com/golang/go> |
| Go release notes 1.21 to 1.27 and release history | Go project | 2023 to 2026 | <https://go.dev/doc/devel/release> |
| Go modules reference | Go project | 2026 | <https://go.dev/ref/mod> |
| Data race detector | Go project | 2026 | <https://go.dev/doc/articles/race_detector> |
| go-cgo-overhead-benchmark | mattn | 2026 | <https://github.com/mattn/go-cgo-overhead-benchmark> |
| purego | Ebitengine | 2026 | <https://github.com/ebitengine/purego> |
| cog desktop plugins map | dvoyni | 2026 | <https://github.com/dvoyni/cog/issues/1175> |
| purego macOS spike | go-gui-org | 2026 | <https://github.com/go-gui-org/go-gui/pull/1162> |
| wazero | wazero project | 2026 | <https://github.com/wazero/wazero> |
| Performance of WebAssembly runtimes in 2026 | Frank Denis | 2026 | <https://00f.net/2026/06/23/webassembly-runtimes-2026/> |
| Using gRPC for local inter-process communication | F. Werner, MPI for Nuclear Physics | 2021 | <https://www.mpi-hd.mpg.de/personalhomes/fwerner/research/2021/09/grpc-for-ipc/> |
| go-plugin | HashiCorp | 2026 | <https://github.com/hashicorp/go-plugin> |
| Rust reference, linkage and functions | Rust project | 2026 | <https://doc.rust-lang.org/reference/linkage.html> |
| rustc platform support and sanitizers | Rust project | 2026 | <https://doc.rust-lang.org/rustc/platform-support.html> |
| crates.io development update | Rust project | 2025 | <https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/> |
| tokio documentation | Tokio project | 2026 | <https://docs.rs/tokio/latest/tokio/> |
| cbindgen | Mozilla | 2026 | <https://github.com/mozilla/cbindgen> |
| wasmtime-go and wasmtime-py | Bytecode Alliance | 2026 | <https://github.com/bytecodealliance/wasmtime-go> |
| duckdb-go-bindings | DuckDB | 2026 | <https://github.com/duckdb/duckdb-go-bindings> |
| confluent-kafka-go | Confluent | 2026 | <https://github.com/confluentinc/confluent-kafka-go> |
| go-libsql | Turso | 2026 | <https://github.com/tursodatabase/go-libsql> |
| automerge, automerge-go, automerge-py | Automerge project | 2024 to 2026 | <https://github.com/automerge/automerge-go> |
| tokenizers Go binding | daulet | 2026 | <https://github.com/daulet/tokenizers> |
| tokenizers | Hugging Face | 2026 | <https://github.com/huggingface/tokenizers> |
| go-sqlite3 | mattn and ncruces | 2026 | <https://github.com/mattn/go-sqlite3> |
| Go module proxy prototype | moq-dev | 2026 | <https://github.com/moq-dev/moq/pull/5853> |
| Go module release commits | appshapes | 2026 | <https://github.com/appshapes/cavalry/pull/431> |
| yggdrasil PyO3 proof of concept | `Unleash` | 2026 | <https://github.com/Unleash/yggdrasil-bindings/issues/132> |
| sdk-rust and sdk-python | Temporal | 2026 | <https://github.com/temporalio/sdk-rust> |
| polars, pydantic, cryptography, lol-html | Polars, Pydantic, PyCA, Cloudflare | 2026 | <https://github.com/pola-rs/polars> |
| release-plz and release-please | release-plz, Google | 2026 | <https://github.com/release-plz/release-plz> |
| Deno FFI | Deno | 2026 | <https://docs.deno.com/runtime/fundamentals/ffi/> |
| GPL FAQ and GPLv3 | Free Software Foundation | 2007 to 2026 | <https://www.gnu.org/licenses/gpl-faq.html> |
| GPL compatibility and MPL 2.0 FAQ | Apache Software Foundation, Mozilla | 2026 | <https://www.apache.org/licenses/GPL-compatibility.html> |
| About large files on GitHub | GitHub | 2026 | <https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github> |
