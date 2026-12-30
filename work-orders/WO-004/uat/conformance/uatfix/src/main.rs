//! Stand-in program for the conformance cases of takt-uat/1 (WO-004, FROZEN). Standard library only.
use std::io::{Read, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
    let code = match arg(0).as_str() {
        "echo" => {
            println!("{}", args[1..].join(" "));
            0
        }
        "cat" => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).unwrap();
            print!("{text}");
            0
        }
        "err" => {
            eprintln!("{}", arg(1));
            arg(2).parse().unwrap_or(1)
        }
        "write" => {
            std::fs::write(arg(1), arg(2)).unwrap();
            0
        }
        "append" => {
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(arg(1)).unwrap();
            writeln!(f, "{}", arg(2)).unwrap();
            0
        }
        "read" => match std::fs::read_to_string(arg(1)) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(_) => {
                eprintln!("no such file: {}", arg(1));
                1
            }
        },
        "rm" => {
            let _ = std::fs::remove_file(arg(1));
            0
        }
        "sleep" => {
            std::thread::sleep(std::time::Duration::from_secs(arg(1).parse().unwrap_or(1)));
            println!("awake");
            0
        }
        "crlf" => {
            print!("a\r\nb\r\n");
            0
        }
        "big" => {
            let n: usize = arg(1).parse().unwrap_or(0);
            let chunk = vec![b'x'; 65536];
            let mut out = std::io::stdout().lock();
            let mut left = n;
            while left > 0 {
                let k = left.min(chunk.len());
                if out.write_all(&chunk[..k]).is_err() {
                    break;
                }
                left -= k;
            }
            0
        }
        "env" => {
            println!("{}", std::env::var(arg(1)).unwrap_or_else(|_| "(unset)".into()));
            0
        }
        "spaces" => {
            println!("  two   words  ");
            println!();
            0
        }
        _ => {
            eprintln!("unknown command");
            64
        }
    };
    std::process::exit(code);
}
