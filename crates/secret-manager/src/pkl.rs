use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;

pub fn load_sync<T>(path: &Path) -> Result<T>
where
    T: DeserializeOwned,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("create Pkl evaluation runtime")?;
    runtime
        .block_on(pklx::eval_to_typed(
            path,
            pklx::pklr::EvalOptions::default(),
        ))
        .map_err(|e| anyhow::anyhow!("evaluate {}: {}", path.display(), e))
}

pub fn string_literal(value: &str) -> String {
    pklx::pkl_string_literal(value)
}

/// Match Java's `Path.toUri()` (used by official Pkl's `reflect.moduleOf(module).uri`):
/// percent-encode ASCII bytes outside RFC 3986 `pchar` / `/`, and keep printable
/// non-ASCII Unicode characters unencoded.
fn file_path_to_pkl_uri(path: &Path) -> Result<String> {
    ensure!(
        path.is_absolute(),
        "cannot represent relative path {} as a file URI",
        path.display()
    );
    let Some(path_str) = path.to_str() else {
        return url::Url::from_file_path(path)
            .map(String::from)
            .map_err(|()| anyhow::anyhow!("cannot represent {} as a file URI", path.display()));
    };
    let mut uri = String::with_capacity("file://".len() + path_str.len());
    uri.push_str("file://");
    for ch in path_str.chars() {
        if ch.is_ascii() {
            let b = ch as u8;
            let unescaped = b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'/' | b'-'
                        | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                        | b'@'
                );
            if unescaped {
                uri.push(ch);
            } else {
                use std::fmt::Write as _;
                let _ = write!(uri, "%{b:02X}");
            }
        } else if !ch.is_control() && !ch.is_whitespace() {
            uri.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).as_bytes() {
                use std::fmt::Write as _;
                let _ = write!(uri, "%{b:02X}");
            }
        }
    }
    Ok(uri)
}

pub(crate) fn validate_with_official_pkl_with_bin(
    path: &Path,
    candidate: &str,
    bin: &Path,
) -> Result<()> {
    let uri = file_path_to_pkl_uri(path)?;
    let mut child = Server(
        Command::new(bin)
            .arg("server")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| {
                format!(
                    "could not run `pkl` to validate {}; install the official Pkl CLI and ensure `pkl` is on PATH",
                    path.display()
                )
            })?,
    );
    let mut input = BufWriter::new(child.0.stdin.take().context("missing Pkl server stdin")?);
    let mut output = BufReader::new(child.0.stdout.take().context("missing Pkl server stdout")?);
    let mut stderr = child.0.stderr.take().context("missing Pkl server stderr")?;
    let diagnostics = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        bytes
    });
    let result = evaluate_candidate(&mut input, &mut output, uri.as_str(), candidate);
    if result.is_err() {
        let _ = child.0.kill();
    }
    drop(input);
    let status = child.0.wait().context("waiting for Pkl server");
    let stderr = diagnostics.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr);
    let failure = match result {
        Ok(Some(error)) => error,
        Ok(None) => {
            let status = status?;
            if status.success() {
                return Ok(());
            }
            format!("server exited with {status}\n{}", stderr.trim())
        }
        Err(err) => format!("{err:#}\n{}", stderr.trim()),
    };
    bail!(
        "`pkl server` rejected {}:\n{}",
        path.display(),
        failure.trim()
    )
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Pkl's stdio protocol uses [message code, property map] MessagePack frames.
fn evaluate_candidate(
    input: &mut impl Write,
    output: &mut impl Read,
    uri: &str,
    candidate: &str,
) -> Result<Option<String>> {
    input.write_all(&[0x92, 0x20, 0x84])?;
    write_string(input, "requestId")?;
    input.write_all(&[1])?;
    for (key, schemes) in [
        (
            "allowedModules",
            &[
                "pkl:",
                "repl:",
                "file:",
                "https:",
                "package:",
                "projectpackage:",
            ][..],
        ),
        (
            "allowedResources",
            &[
                "env:",
                "prop:",
                "file:",
                "http:",
                "https:",
                "package:",
                "projectpackage:",
            ][..],
        ),
    ] {
        write_string(input, key)?;
        input.write_all(&[0x90 | u8::try_from(schemes.len())?])?;
        for scheme in schemes {
            write_string(input, scheme)?;
        }
    }
    write_string(input, "env")?;
    let env: Vec<_> = std::env::vars_os().collect();
    input.write_all(&[0xdf])?;
    input.write_all(&u32::try_from(env.len())?.to_be_bytes())?;
    for (key, value) in env {
        write_string(input, &key.to_string_lossy())?;
        write_string(input, &value.to_string_lossy())?;
    }
    input.flush()?;
    let response = read_response(output, 0x21, 1)?;
    if response.error.is_some() {
        return Ok(response.error);
    }
    let evaluator = response.evaluator.context("missing Pkl evaluator ID")?;

    input.write_all(&[0x92, 0x23, 0x85])?;
    write_string(input, "requestId")?;
    input.write_all(&[2])?;
    write_evaluator(input, evaluator)?;
    for (key, value) in [
        ("moduleUri", uri),
        ("moduleText", candidate),
        // Force full evaluation and type-checking of `scopes` and legacy root
        // projections without imposing PCF/JSON rendering on unrelated module
        // properties (such as functions, non-string Mapping keys, or scalar `output.value`).
        (
            "expr",
            "new PcfRenderer {}.renderValue(List(scopes, module.getPropertyOrNull(\"canPersonalPcEnv\"), module.getPropertyOrNull(\"sharedPersonalPcEnv\")))",
        ),
    ] {
        write_string(input, key)?;
        write_string(input, value)?;
    }
    input.flush()?;
    let response = read_response(output, 0x24, 2)?;
    ensure!(
        response.evaluator == Some(evaluator),
        "unexpected Pkl evaluator ID"
    );
    ensure!(
        response.error.is_some() || response.result,
        "missing Pkl evaluation result"
    );
    input.write_all(&[0x92, 0x22, 0x81])?;
    write_evaluator(input, evaluator)?;
    input.flush()?;
    Ok(response.error)
}

fn write_string(out: &mut impl Write, value: &str) -> Result<()> {
    out.write_all(&[0xdb])?;
    out.write_all(&u32::try_from(value.len())?.to_be_bytes())?;
    out.write_all(value.as_bytes())?;
    Ok(())
}

fn write_evaluator(out: &mut impl Write, id: i64) -> Result<()> {
    write_string(out, "evaluatorId")?;
    out.write_all(&[0xd3])?;
    out.write_all(&id.to_be_bytes())?;
    Ok(())
}

#[derive(Default)]
struct Response {
    evaluator: Option<i64>,
    error: Option<String>,
    result: bool,
}

fn read_response(input: &mut impl Read, expected: i64, request: i64) -> Result<Response> {
    loop {
        let array = read_bytes::<1>(input)?[0];
        let len = match array {
            0x90..=0x9f => u32::from(array & 0xf),
            0xdc => u16::from_be_bytes(read_bytes(input)?).into(),
            0xdd => u32::from_be_bytes(read_bytes(input)?),
            _ => bail!("expected a Pkl server frame array"),
        };
        ensure!(len == 2, "expected two elements in Pkl server frame");
        let code = read_int(input)?;
        ensure!(
            code == expected || code == 0x25,
            "unexpected Pkl message code {code:#x}"
        );
        let map = read_bytes::<1>(input)?[0];
        let len = match map {
            0x80..=0x8f => u32::from(map & 0xf),
            0xde => u16::from_be_bytes(read_bytes(input)?).into(),
            0xdf => u32::from_be_bytes(read_bytes(input)?),
            _ => bail!("expected a Pkl server property map"),
        };
        let mut response = Response::default();
        let mut request_id = None;
        for _ in 0..len {
            match read_string(input)?.as_str() {
                "requestId" => request_id = Some(read_int(input)?),
                "evaluatorId" => response.evaluator = Some(read_int(input)?),
                "error" => response.error = Some(read_string(input)?),
                "result" => {
                    // The result's encoded value is not needed for validation.
                    let len = match read_bytes::<1>(input)?[0] {
                        0xc4 => u32::from(read_bytes::<1>(input)?[0]),
                        0xc5 => u16::from_be_bytes(read_bytes(input)?).into(),
                        0xc6 => u32::from_be_bytes(read_bytes(input)?),
                        _ => bail!("expected Pkl result bytes"),
                    };
                    let len = u64::from(len);
                    ensure!(
                        io::copy(&mut input.take(len), &mut io::sink())? == len,
                        "truncated Pkl result"
                    );
                    response.result = true;
                }
                "level" if code == 0x25 => {
                    read_int(input)?;
                }
                "message" | "frameUri" if code == 0x25 => {
                    read_string(input)?;
                }
                field => bail!("unexpected Pkl message field {field:?}"),
            }
        }
        if code == expected && request_id == Some(request) {
            return Ok(response);
        }
    }
}

fn read_bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_int(input: &mut impl Read) -> Result<i64> {
    let tag = read_bytes::<1>(input)?[0];
    Ok(match tag {
        0x00..=0x7f | 0xe0..=0xff => i8::from_be_bytes([tag]).into(),
        0xcc => read_bytes::<1>(input)?[0].into(),
        0xcd => u16::from_be_bytes(read_bytes(input)?).into(),
        0xce => u32::from_be_bytes(read_bytes(input)?).into(),
        0xcf => i64::try_from(u64::from_be_bytes(read_bytes(input)?))?,
        0xd0 => i8::from_be_bytes(read_bytes(input)?).into(),
        0xd1 => i16::from_be_bytes(read_bytes(input)?).into(),
        0xd2 => i32::from_be_bytes(read_bytes(input)?).into(),
        0xd3 => i64::from_be_bytes(read_bytes(input)?),
        _ => bail!("expected a Pkl protocol integer"),
    })
}

fn read_string(input: &mut impl Read) -> Result<String> {
    let tag = read_bytes::<1>(input)?[0];
    let len = match tag {
        0xa0..=0xbf => u32::from(tag & 0x1f),
        0xd9 => u32::from(read_bytes::<1>(input)?[0]),
        0xda => u16::from_be_bytes(read_bytes(input)?).into(),
        0xdb => u32::from_be_bytes(read_bytes(input)?),
        _ => bail!("expected a Pkl protocol string"),
    };
    let mut value = String::new();
    ensure!(
        input.take(u64::from(len)).read_to_string(&mut value)? == usize::try_from(len)?,
        "truncated Pkl protocol string"
    );
    Ok(value)
}
