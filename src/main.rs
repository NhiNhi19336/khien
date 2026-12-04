//! khien — giao diện dòng lệnh.

use anyhow::Result;
use clap::{Parser, Subcommand};
use khien::{detonate, execgate, guard, honeypot, honeytoken, rules, scanner, shield, sim, tripwire};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "khien", about = "Quét mã độc và chặn hành vi khai thác trên Linux")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Đường dẫn luật quét file (mặc định: luật nhúng sẵn).
    #[arg(long, global = true)]
    signatures: Option<PathBuf>,
    /// Đường dẫn luật khiên (mặc định: luật nhúng sẵn).
    #[arg(long, global = true)]
    shields: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Quét một đường dẫn, báo file khớp luật.
    Scan {
        path: PathBuf,
        /// Cách ly file bị bắt vào thư mục này.
        #[arg(long)]
        quarantine: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Trả file đã cách ly về chỗ cũ theo sha256.
    Restore {
        sha256: String,
        #[arg(long)]
        dir: PathBuf,
    },
    /// Giám sát tiến trình mới, chặn theo khiên.
    Shield {
        /// Chu kỳ quét /proc, mili-giây.
        #[arg(long, default_value_t = 200)]
        interval_ms: u64,
        /// Chỉ báo, không diệt.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        /// Xét cả tiến trình đang chạy từ trước.
        #[arg(long)]
        include_existing: bool,
    },
    /// Sinh mẫu tấn công vô hại vào thư mục lab.
    Simulate {
        #[arg(long, default_value = "/tmp/khien-lab")]
        lab: PathBuf,
        /// Chọn kỹ thuật cụ thể; để trống là tất cả.
        #[arg(value_enum)]
        techniques: Vec<sim::Technique>,
        /// Thời gian sống của tiến trình mẫu, giây.
        #[arg(long, default_value_t = 2)]
        secs: u64,
    },
    /// Đặt hoặc theo dõi mồi nhử (honeytoken).
    Honeytoken {
        #[command(subcommand)]
        action: HoneyAction,
    },
    /// Chạy máy bẫy (honeypot): dịch vụ giả, ghi lại kẻ gõ cửa.
    Honeypot {
        #[arg(long, default_value = "127.0.0.1:2222")]
        addr: String,
        #[arg(long, default_value = "ssh")]
        service: String,
        #[arg(long)]
        json: bool,
    },
    /// Cổng chặn exec trước khi chạy (fanotify), theo mount.
    Execgate {
        /// Đường dẫn bất kỳ trên mount cần canh.
        path: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// Cho mẫu nổ trong hộp cát rồi soi bộ nhớ (ép tự giải nén).
    Detonate {
        /// Chương trình cần nổ; để trống để chạy mẫu tự-giải-nén minh họa.
        program: Option<PathBuf>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Canh các file trọng yếu (File Integrity Monitoring).
    Tripwire {
        /// File cần canh; để trống dùng danh sách mặc định.
        paths: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Tường thành: chạy nhiều khiên cùng lúc, tự phục hồi khi lỗi.
    Guard {
        #[arg(long, default_value_t = 200)]
        interval_ms: u64,
        #[arg(long)]
        dry_run: bool,
    },
    /// Liệt kê luật đang nạp.
    Rules,
    /// Dùng nội bộ cho mẫu web-shell.
    #[command(name = "__fakeweb", hide = true)]
    Fakeweb { secs: u64 },
}

#[derive(Subcommand)]
enum HoneyAction {
    /// Đặt mồi vào thư mục.
    Plant {
        dir: PathBuf,
    },
    /// Theo dõi mồi đã đặt; báo khi có tiến trình chạm vào.
    Watch {
        dir: PathBuf,
        /// Chặn luôn thao tác mở của kẻ khác (cần hỗ trợ của kernel).
        #[arg(long)]
        block: bool,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    // Chặn cờ nội bộ trước clap, phòng khi nhị phân này được dùng làm mẫu.
    sim::intercept_subprocess();

    let cli = Cli::parse();
    let sig_path = cli.signatures.as_deref();
    let shield_path = cli.shields.as_deref();

    match cli.cmd {
        Cmd::Fakeweb { secs } => sim::fakeweb(secs),

        Cmd::Scan { path, quarantine, json } => {
            let sc = scanner::Scanner::new(rules::load_signatures(sig_path)?)?;
            let mut all = Vec::new();
            let st = sc.scan_tree(&path, |p, f| {
                if json {
                    all.extend(f.iter().cloned());
                } else {
                    for x in f {
                        println!(
                            "[{}] {:<10} {:<28} {}  {}",
                            x.severity, x.layer, x.rule, x.detail, p.display()
                        );
                    }
                }
                if let Some(qdir) = &quarantine {
                    match scanner::quarantine(p, f, qdir) {
                        Ok(d) => eprintln!("  cách ly -> {}", d.display()),
                        Err(e) => eprintln!("  cách ly lỗi: {e}"),
                    }
                }
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
            }
            eprintln!(
                "quét {} file, {} bị gắn cờ, {} bỏ qua, {} lỗi",
                st.files, st.flagged, st.skipped, st.errors
            );
            if st.flagged > 0 {
                std::process::exit(1);
            }
        }

        Cmd::Restore { sha256, dir } => {
            let p = scanner::restore(&sha256, &dir)?;
            println!("đã trả về {}", p.display());
        }

        Cmd::Shield { interval_ms, dry_run, json, include_existing } => {
            let r = rules::load_shields(shield_path)?;
            shield::run(r, Duration::from_millis(interval_ms), dry_run, json, include_existing);
        }

        Cmd::Simulate { lab, techniques, secs } => {
            sim::run_cli(&techniques, &lab, secs)?;
        }

        Cmd::Honeytoken { action } => match action {
            HoneyAction::Plant { dir } => {
                let decoys = honeytoken::plant(&dir, honeytoken::KINDS)?;
                for d in &decoys {
                    println!("đặt mồi {} ({})", d.path.display(), d.kind);
                }
                eprintln!("theo dõi bằng: khien honeytoken watch {}", dir.display());
            }
            HoneyAction::Watch { dir, block, json } => {
                let decoys = honeytoken::load_manifest(&dir)?;
                eprintln!("khien honeytoken: canh {} mồi trong {}", decoys.len(), dir.display());
                honeytoken::watch(&decoys, block, |t| honeytoken::print_trip(&t, json))?;
            }
        },

        Cmd::Honeypot { addr, service, json } => {
            honeypot::listen(&addr, &service, false, |p| honeypot::print_probe(&p, json))?;
        }

        Cmd::Execgate { path, dry_run } => {
            let mount = execgate::mount_of(&path);
            let rules = rules::load_shields(shield_path)?;
            let stats = execgate::GateStats::default();
            eprintln!(
                "khien execgate: canh mount {}{}",
                mount.display(),
                if dry_run { " (chế độ thử)" } else { "" }
            );
            execgate::run(&mount, rules, dry_run, &stats, |p, denied| {
                if let Some(rule) = denied {
                    println!(
                        "[CHẶN] exec {} (parent={}) vi phạm {}",
                        p.exe.as_deref().unwrap_or("?"),
                        p.parent_comm,
                        rule
                    );
                }
            })?;
        }

        Cmd::Detonate { program, args } => {
            let sc = scanner::Scanner::new(rules::load_signatures(sig_path)?)?;
            let report = match program {
                Some(p) => detonate::detonate(&sc, &p, &args, Duration::from_millis(300))?,
                None => detonate::detonate_self_unpack(&sc, 2)?,
            };
            detonate::print_report(&report);
            if report.findings.is_empty() {
                std::process::exit(1);
            }
        }

        Cmd::Tripwire { paths, json } => {
            let list = if paths.is_empty() { tripwire::default_paths() } else { paths };
            // Dừng bằng Ctrl-C (tiến trình bị kết thúc); cờ này không bao giờ bật.
            let stop = std::sync::atomic::AtomicBool::new(false);
            tripwire::watch(&list, &stop, |c| tripwire::print_change(&c, json))?;
        }

        Cmd::Guard { interval_ms, dry_run } => {
            let r = rules::load_shields(shield_path)?;
            guard::run(r, tripwire::default_paths(), Duration::from_millis(interval_ms), dry_run);
        }

        Cmd::Rules => {
            let sigs = rules::load_signatures(sig_path)?;
            println!("# luật quét file");
            for h in &sigs.hash {
                println!("hash       {:<28} {}", h.name, h.severity);
            }
            for s in &sigs.signature {
                println!("signature  {:<28} {} ({} mẫu)", s.name, s.severity, s.patterns()?.len());
            }
            println!("# khiên hành vi");
            for r in rules::load_shields(shield_path)? {
                println!(
                    "shield     {:<28} {} {:?} {}",
                    r.name,
                    r.severity,
                    r.action,
                    r.attack.as_deref().unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}
