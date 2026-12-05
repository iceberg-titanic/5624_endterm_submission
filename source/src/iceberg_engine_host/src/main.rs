// TUNABLE PARAMETERS
/// Python module that implements the protocol (`src/iceberg_engine`, or a compiled `.pyd`/`.so`).
const PY_MODULE: &str = "iceberg_engine";
/// Extra `sys.path` entries, OS path-list syntax. Inserted first.
const ENV_PYTHONPATH: &str = "ICEBERG_PYTHONPATH";
/// A virtualenv whose site-packages should be visible (falls back to `VIRTUAL_ENV`, then `<repo>/.venv`).
const ENV_VENV: &str = "ICEBERG_VENV";
/// Largest accepted request line. A longer line desynchronises the stream, so the host exits.
const MAX_REQUEST_BYTES: u64 = 32 * 1024 * 1024;
/// How many parent directories of the executable are searched for a source checkout.
const SOURCE_SEARCH_DEPTH: usize = 6;

// Iceberg engine host.
//
// Started only by the UI (`iceberg`) as a child process. Embeds CPython through PyO3, imports
// `iceberg_engine`, and relays newline-delimited JSON between the UI and `iceberg_engine.dispatch`:
//
// * requests arrive on a private duplicate of stdin, responses leave on a private duplicate of stdout;
// * Python's own stdout (fd 1, `sys.stdout`) is redirected to stderr before any pipeline code runs,
//   so a stray `print` in a dependency can never inject a forged protocol line;
// * Python's own stdin (fd 0, `sys.stdin`) is pointed at the null device, so no dependency can read a
//   request, and none can wait on the pipe: on Windows any call on a pipe handle (even a status query) waits
//   until a read pending on it returns, and this host always has one pending. numpy's OpenBLAS queries fd 0
//   when it loads, so `import numpy` (first reached through torch, in the middle of a run) hung until the
//   UI happened to send its next request;
// * nothing is bound to a socket, path or port: only the parent holds the pipe handles;
// * stdin EOF (UI closed or crashed) ends the process.
//
// The host owns no protocol logic and no security decisions; `iceberg_engine` validates every request.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pyo3::prelude::*;
use pyo3::types::{PyCFunction, PyDict, PyList, PyTuple};

type Out = Arc<Mutex<BufWriter<File>>>;

fn main() {
    let out: Out = match protocol_out() {
        Ok(file) => Arc::new(Mutex::new(BufWriter::new(file))),
        Err(e) => {
            eprintln!("iceberg-engine: cannot duplicate stdout: {e}");
            std::process::exit(2);
        }
    };
    let requests = match protocol_in() {
        Ok(file) => file,
        Err(e) => {
            eprintln!("iceberg-engine: cannot duplicate stdin: {e}");
            std::process::exit(2);
        }
    };

    Python::initialize();
    let (module, hello) = Python::attach(|py| match boot(py) {
        Ok((module, hello)) => (Some(module), hello),
        Err(e) => {
            e.print(py);
            let hello = serde_json::json!({
                "id": null, "kind": "hello", "ok": false, "protocol": 1,
                "python": Python::version_str().split_whitespace().next().unwrap_or("?"),
                "error": format!("could not load {PY_MODULE}: {e}"),
            });
            (None, hello.to_string())
        }
    });
    write_line(&out, &hello);
    let module = module.map(Arc::new);

    let mut stdin = BufReader::new(requests);
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        match (&mut stdin).take(MAX_REQUEST_BYTES + 1).read_until(b'\n', &mut buf) {
            Ok(0) => break, // UI closed the pipe
            Ok(_) if buf.len() as u64 > MAX_REQUEST_BYTES => {
                // The rest of the line is still in the pipe, so the stream is out of sync: tell the UI why, then
                // exit non-zero so it reports a failure instead of waiting for a reply that never comes.
                eprintln!("iceberg-engine: request line over {MAX_REQUEST_BYTES} bytes; exiting");
                write_line(&out, &error_line(None, "request_too_large",
                    &format!("request line over {MAX_REQUEST_BYTES} bytes; engine restarting")));
                let _ = out.lock().map(|mut w| w.flush());
                std::process::exit(3);
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("iceberg-engine: stdin read failed: {e}");
                break;
            }
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            write_line(&out, &error_line(None, "bad_request", "request is not UTF-8"));
            continue;
        };
        let line = line.trim_end_matches(['\r', '\n']).to_owned();
        if line.trim().is_empty() {
            continue;
        }
        match &module {
            Some(module) => {
                let (module, out) = (Arc::clone(module), Arc::clone(&out));
                // One thread per request: a long pipeline run must not block status or history requests.
                // Python serialises bytecode on the GIL; model calls release it while they wait.
                std::thread::spawn(move || handle(&module, &out, line));
            }
            None => {
                let id = serde_json::from_str::<serde_json::Value>(&line)
                    .ok()
                    .and_then(|v| v.get("id").and_then(serde_json::Value::as_i64));
                write_line(&out, &error_line(id, "engine_unavailable", "the Python engine failed to load"));
            }
        }
    }
    let _ = out.lock().map(|mut w| w.flush());
    // Pending request threads are abandoned: the UI that asked for them is gone.
    std::process::exit(0);
}

/// Configure `sys.path`, redirect Python's stdout and stdin, import the engine module and run its boot().
fn boot(py: Python<'_>) -> PyResult<(Py<PyAny>, String)> {
    let (front, back, venv) = python_paths();
    let locals = PyDict::new(py);
    locals.set_item("front", PyList::new(py, front.iter().map(|p| p.to_string_lossy()))?)?;
    locals.set_item("back", PyList::new(py, back.iter().map(|p| p.to_string_lossy()))?)?;
    locals.set_item("venv", venv.map(|p| p.to_string_lossy().into_owned()))?;
    let setup = CString::new(
        r#"
import os, sys, site
os.dup2(2, 1)               # C-level writes to fd 1 now go to stderr
sys.stdout = sys.stderr     # and so do Python-level prints
_nul = os.open(os.devnull, os.O_RDONLY)
os.dup2(_nul, 0)            # fd 0 is the null device now; the host reads requests from its own duplicate
os.close(_nul)
sys.stdin = open(os.devnull, encoding="utf-8")
# A subprocess needs the app's Python CLI; the embedding host is not a Python CLI.
# A venv keeps it in Scripts/ (Windows) or bin/; a plain install (the shipped python/) at its root on Windows.
_home = os.environ.get("PYTHONHOME")
if venv:
    sys._iceberg_worker_python = os.path.abspath(os.path.join(venv, *(("Scripts", "python.exe") if os.name == "nt" else ("bin", "python3"))))
elif _home:
    sys._iceberg_worker_python = os.path.abspath(os.path.join(_home, *(("python.exe",) if os.name == "nt" else ("bin", "python3"))))
else:
    sys._iceberg_worker_python = None
if venv:
    sp = os.path.join(venv, "Lib", "site-packages") if os.name == "nt" else os.path.join(
        venv, "lib", f"python{sys.version_info[0]}.{sys.version_info[1]}", "site-packages")
    if os.path.isdir(sp):
        site.addsitedir(sp)
    elif os.name != "nt":
        # The venv was made with another Python than the libpython this host is linked against; none of
        # its packages would import (the first failure is usually eth_abi). Say so instead.
        have = sorted(d for d in os.listdir(os.path.join(venv, "lib")) if d.startswith("python")) if os.path.isdir(os.path.join(venv, "lib")) else []
        raise RuntimeError(
            f"engine host runs Python {sys.version_info[0]}.{sys.version_info[1]} but the venv {venv} has "
            f"{', '.join(have) or 'no lib/python*'}; rebuild the host with PYO3_PYTHON={venv}/bin/python3 "
            f"(needs that Python's libpython .so, e.g. the python3.X-devel package)")
for p in reversed(front):
    if p not in sys.path:
        sys.path.insert(0, p)
for p in back:
    if p not in sys.path:
        sys.path.append(p)
"#,
    )
    .expect("setup code has no NUL");
    py.run(&setup, None, Some(&locals))?;
    let module = py.import(PY_MODULE)?;
    let hello: String = module.call_method0("boot")?.extract()?;
    Ok((module.into_any().unbind(), hello))
}

/// (inserted before stdlib, appended after site-packages, virtualenv root)
fn python_paths() -> (Vec<PathBuf>, Vec<PathBuf>, Option<PathBuf>) {
    let mut front = Vec::new();
    let mut back = Vec::new();
    if let Some(v) = std::env::var_os(ENV_PYTHONPATH) {
        front.extend(std::env::split_paths(&v));
    }
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let repo = exe_dir.as_ref().and_then(|dir| {
        dir.ancestors()
            .take(SOURCE_SEARCH_DEPTH)
            .find(|a| a.join("src").join(PY_MODULE).join("__init__.py").is_file())
            .map(Path::to_path_buf)
    });
    if let Some(repo) = &repo {
        // Source checkout: import roots `src/` packages and `fixtures`.
        front.push(repo.join("src"));
        front.push(repo.clone());
    }
    if let Some(dir) = exe_dir {
        // Release layout: compiled engine module next to the executable. Appended, so a stray file
        // next to the exe can never shadow a standard-library module.
        back.push(dir);
    }
    let venv = std::env::var_os(ENV_VENV)
        .or_else(|| std::env::var_os("VIRTUAL_ENV"))
        .map(PathBuf::from)
        .or_else(|| repo.map(|r| r.join(".venv")).filter(|v| v.is_dir()));
    (front, back, venv)
}

fn handle(module: &Py<PyAny>, out: &Out, line: String) {
    let result = Python::attach(|py| -> PyResult<String> {
        let sink = Arc::clone(out);
        let emit = PyCFunction::new_closure(
            py,
            Some(c"emit"),
            None,
            move |args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                let text: String = args.get_item(0)?.extract()?;
                write_line(&sink, &text);
                Ok(())
            },
        )?;
        module.bind(py).call_method1("dispatch", (line.as_str(), emit))?.extract()
    });
    match result {
        Ok(text) => write_line(out, &text),
        Err(e) => {
            Python::attach(|py| e.print(py));
            let id = serde_json::from_str::<serde_json::Value>(&line)
                .ok()
                .and_then(|v| v.get("id").and_then(serde_json::Value::as_i64));
            write_line(out, &error_line(id, "internal", "engine dispatch raised; see engine log"));
        }
    }
}

/// One protocol line. Embedded newlines would split a message, so they are flattened (valid JSON never
/// contains a raw newline, so this only ever touches malformed output, which the UI then rejects).
fn write_line(out: &Out, text: &str) {
    let mut line = text.replace(['\n', '\r'], " ");
    line.push('\n');
    if let Ok(mut w) = out.lock() {
        if w.write_all(line.as_bytes()).and_then(|_| w.flush()).is_err() {
            // The UI is gone; nothing left to serve.
            std::process::exit(0);
        }
    }
}

fn error_line(id: Option<i64>, code: &str, message: &str) -> String {
    serde_json::json!({"id": id, "kind": "error", "error": {"code": code, "message": message}}).to_string()
}

/// A private duplicate of the stdin handle, taken before Python starts and points fd 0 at the null device.
fn protocol_in() -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(File::from(io::stdin().as_handle().try_clone_to_owned()?))
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(File::from(io::stdin().as_fd().try_clone_to_owned()?))
    }
}

/// A private duplicate of the stdout handle, taken before Python starts and redirects fd 1.
fn protocol_out() -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(File::from(io::stdout().as_handle().try_clone_to_owned()?))
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(File::from(io::stdout().as_fd().try_clone_to_owned()?))
    }
}
