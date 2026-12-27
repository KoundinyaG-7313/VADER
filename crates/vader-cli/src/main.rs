use clap::{Parser, Subcommand};
use vader_crypto::{LogRatchet, verify_chain};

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

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::SelfTest => {
            let key = [0x99; 32];
            let mut ratchet = LogRatchet::new(key);
            let payload = b"vader-selftest-event";
            let rec = ratchet.seal_batch(payload);
            verify_chain(key, &[(rec, payload)]).expect("Self-test chain verification failed");
            println!("VADER self-test PASSED, blake3 ratchet verified.")
        }
    }
}