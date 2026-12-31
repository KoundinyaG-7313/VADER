# VADER: Vigilant & Active Endpoint Detection and Response

It is basically an in-beta EDR (Endpoint Detection and Response) for Linux written in Rust. Current functionality includes the EDR agent hardening itself at startup so it can't be manipulated (verified with core dumps, privilege gain, tracer check, and guarded memory-locked keys). Every event is locked to memory via Blake3 ratchets and mlock. The CLI also is coded to run a self-test at startup to check for runtime errors. Persistent storage and full 4-column UID parsing are not in...yet.

To use, it will require Linux 4.14+ and enough ulimit -l for locked pages. 

Then, Download the release binaries and SHA256SUMS.txt, then run the below given commands in a sudo terminal:

  sha256sum -c SHA256SUMS.txt
  chmod +x vader-cli vader-agent
  ./vader-cli self-test
  ./vader-agent

Or build from source with: cargo build --release --workspace (binaries land in target/release/). Press Ctrl+C to stop. 

It should look like this:

1) Startup:
<img width="670" height="124" alt="image" src="https://github.com/user-attachments/assets/a9fff0fa-4b72-48ab-bd08-cfb2c89d541e" />
<br><br>
2) Runtime:
<img width="713" height="290" alt="image" src="https://github.com/user-attachments/assets/65239e73-3a16-47af-9843-4ab30bc77389" />
<br><br>
3) Quitting the Program: 
<img width="643" height="110" alt="image" src="https://github.com/user-attachments/assets/166d4c4e-d2c0-4ed3-8b4b-40b8ee65d7ea" />


