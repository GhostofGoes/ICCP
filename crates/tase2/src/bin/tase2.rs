// SPDX-License-Identifier: GPL-3.0-or-later

//! The `tase2` program, which prints the ICCP traffic of a capture file.

#![forbid(unsafe_code)]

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
    /// The command prints one line for each PDU of each protocol layer, up to the MMS PDU.
    ///
    /// The exit code is 0 with no decode error, and 1 with one or more ERROR or LOST lines. It is 2
    /// if the command cannot read the file or write the output.
    Decode(DecodeArgs),
}

#[derive(Args)]
struct DecodeArgs {
    /// The pcap or pcapng file, also with gzip compression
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
    /// The result after a RESYNC line is a guess. A capture can be made to give PDUs that the
    /// connection did not have.
    #[arg(long)]
    resync: bool,
}

fn main() -> ExitCode {
    let Command::Decode(args) = Cli::parse().command;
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
