// SPDX-License-Identifier: GPL-3.0-or-later

//! The `tase2` program, which prints the ICCP traffic of a capture file.

#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tase2::cli::capture::CaptureError;
use tase2::cli::decode::{DecodeOptions, run};
use tase2::dialect::Mode;

/// Tools for ICCP (TASE.2, IEC 60870-6)
#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the PDUs of a capture file
    ///
    /// The command prints one line for each PDU from COTP to MMS. The presentation PDU of a data
    /// transfer has no line of its own.
    ///
    /// After a GAP or an ERROR line, the next message of that side can have only its COTP lines. A
    /// GAP and a PARTIAL line are not errors.
    ///
    /// The command skips an IP fragment and a packet whose TCP header is not complete, with no
    /// message.
    ///
    /// The exit code is 0 with no decode error, and 1 with one or more ERROR or LOST lines. It is 2
    /// if the command cannot read the file or write the output. It is also 2 for a cut file, a
    /// damaged record, or packets with another link type. The command then first prints the lines
    /// that it can. The exit code is also 0 if the command stops because the reader of the output
    /// closed it.
    Decode(DecodeArgs),
}

#[derive(Args)]
struct DecodeArgs {
    /// The pcap or pcapng file, also with gzip compression
    ///
    /// The command uses only packets with the link type Ethernet.
    file: PathBuf,
    /// The TCP port of the connections
    #[arg(long, default_value_t = DecodeOptions::default().port)]
    port: u16,
    /// Reject the known deviations of real peers, which are NOTE lines without this flag
    #[arg(long)]
    strict: bool,
    /// Continue with a guess when the start of the next frame is not known
    ///
    /// The cause is octets that the capture does not hold, or a wrong frame header. The command
    /// then prints a RESYNC line at the next segment that starts like a frame, and continues there.
    ///
    /// The first message after a RESYNC line can have only its COTP lines, because it can be the
    /// end of a longer message.
    ///
    /// The result after a RESYNC line is a guess. A capture can be made to give PDUs that the
    /// connection did not have.
    #[arg(long)]
    resync: bool,
}

fn main() -> ExitCode {
    let args = match Cli::try_parse() {
        Ok(Cli {
            command: Command::Decode(args),
        }) => args,
        Err(error) => return report_usage(&error),
    };
    match decode(&args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        // The reader of the output has enough, for example `head`.
        Err(CaptureError::Output(error)) if error.kind() == ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(error) => {
            // With no standard error stream, the exit code is the only report.
            let _ = writeln!(io::stderr(), "tase2: {error}");
            ExitCode::from(2)
        }
    }
}

/// Writes an error of the arguments, or the help, and returns the exit code of `clap` for it.
///
/// The text repeats an argument, for example the name of a file. A control character in it must not
/// get to the terminal. The function therefore parses the arguments again, with each control
/// character in its escaped form. The text then has only the line breaks of `clap`.
fn report_usage(error: &clap::Error) -> ExitCode {
    let text = match Cli::try_parse_from(env::args_os().map(escape_argument)) {
        Err(error) => error.render().to_string(),
        // No argument is known to lose its error in the escaped form.
        Ok(_) => escape(&error.render().to_string()),
    };
    // As `clap` does, ignore an output that is closed.
    let _ = if error.use_stderr() {
        io::stderr().write_all(text.as_bytes())
    } else {
        io::stdout().write_all(text.as_bytes())
    };
    ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(2))
}

fn escape_argument(argument: OsString) -> OsString {
    match argument.to_str() {
        Some(text) if !text.contains(char::is_control) => argument,
        _ => escape(&argument.to_string_lossy()).into(),
    }
}

/// Replaces each control character with its escape sequence in Rust.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

/// Prints the PDUs, and returns the count of decode errors.
fn decode(args: &DecodeArgs) -> Result<u32, CaptureError> {
    let mut options = DecodeOptions::default();
    options.port = args.port;
    options.resync = args.resync;
    if args.strict {
        options.mode = Mode::Strict;
    }
    let file = File::open(&args.file).map_err(CaptureError::Io)?;
    run(file, &options, &mut BufWriter::new(io::stdout().lock()))
}
