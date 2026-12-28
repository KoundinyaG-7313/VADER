#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::io::{self, Write};
use vader_crypto::{CryptoError, LogRatchet, verify_chain};
use std::process::ExitCode;

///known-answer test vector
const SELFTEST_KAT_KEY: [u8; 32] = [0x99; 32];

#[derive(Parser)]
#[command(name = "vader", about = "VADER Endpoint Detection and Response CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    ///Run the Ratchet and Selt-Test
    SelfTest,
}

fn run_self_test() -> Result<(), String> {
    let mut ratchet = LogRatchet::try_new(&SELFTEST_KAT_KEY)
        .map_err(|e| format!("failed to initialize ratchet: {e}"))?;

    let payload = b"vader-selftest-event";
    let rec = ratchet
        .seal_batch(payload)
        .map_err(|e| format!("failed to seal test payload: {e}"))?;

    verify_chain(&SELFTEST_KAT_KEY, &[(rec.clone(),payload)])
        .map_err(|e| format!("valid chain verification failed: {e}"))?;

    let tampered = b"vader-selftest-evemt"; //event misspelled to evemt deliberately to ensure that it doesn't match the payload byte-for-byte
    match verify_chain(&SELFTEST_KAT_KEY, &[(rec, tampered)]) {
        Err(CryptoError::TamperDetected(0)) => Ok(()),
        other => Err(format!("expected TamperDetected(0), got {other:?}")),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::SelfTest => match run_self_test() {
            Ok(()) => { 
                let _ = writeln!(
                    io::stdout().lock(),
                    "VADER self-test PASSED: Blake3 ratchet and tamper detection verified."
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                let _ = writeln!(io::stderr().lock(), "VADER self-test FAILED: {e}");
                ExitCode::FAILURE
            }
        },
    }
}