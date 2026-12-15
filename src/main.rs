//! khien — giao diện dòng lệnh.

use anyhow::Result;
use clap::{Parser, Subcommand};
use khien::{baseline, detonate, execgate, guard, honeypot, honeytoken, journal, patrol, rules, scanner, shield, sim, tripwire, vault};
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
    /// Học thói quen exec của máy, rồi báo cặp cha -> con chưa từng thấy.
    Baseline {
        #[command(subcommand)]
        action: BaselineAction,
    },
    /// Kho khóa: tạo khóa (có hậu lượng tử), ký, niêm phong, canh file khóa.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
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
        /// File cấu hình (vd /etc/khien/khien.toml). Không có thì chạy shield
        /// và tripwire với giá trị mặc định.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        interval_ms: Option<u64>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Chuẩn bị máy theo cấu hình: đặt mồi, tạo thư mục trạng thái, kiểm tra.
    Setup {
        #[arg(long, default_value = "/etc/khien/khien.toml")]
        config: PathBuf,
    },
    /// Tuần tra một lần: so trạng thái máy với lần trước, báo chỗ mới, mất, đổi.
    Patrol {
        #[command(flatten)]
        at: StateAt,
        /// Chỉ xem, không lưu làm mốc mới (để guard vẫn thấy chỗ đổi).
        #[arg(long)]
        no_save: bool,
        #[arg(long)]
        json: bool,
    },
    /// Sổ trực: trạng thái guard và sự kiện trong N giờ qua.
    Report {
        #[command(flatten)]
        at: StateAt,
        #[arg(long, default_value_t = 24)]
        hours: u64,
        /// Số sự kiện mới nhất in kèm.
        #[arg(long, default_value_t = 10)]
        recent: usize,
        #[arg(long)]
        json: bool,
    },
    /// Máy chủ MCP qua stdio cho trợ lý AI: chỉ đọc (report, patrol không lưu mốc).
    Mcp {
        #[command(flatten)]
        at: StateAt,
    },
    /// Liệt kê luật đang nạp.
    Rules,
    /// Dùng nội bộ cho mẫu web-shell.
    #[command(name = "__fakeweb", hide = true)]
    Fakeweb { secs: u64 },
}

/// Thư mục trạng thái: lấy từ --state-dir, hoặc từ cấu hình
/// (mặc định /etc/khien/khien.toml nếu có).
#[derive(clap::Args)]
struct StateAt {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

impl StateAt {
    fn dir(self) -> Result<PathBuf> {
        if let Some(d) = self.state_dir {
            return Ok(d);
        }
        let p = self.config.or_else(|| Some(PathBuf::from("/etc/khien/khien.toml")).filter(|p| p.exists()));
        Ok(match p {
            Some(p) => khien::config::Config::load(&p)?.state_dir,
            None => khien::config::Config::default().state_dir,
        })
    }
}

#[derive(Subcommand)]
enum BaselineAction {
    /// Ghi lại mọi exec trên mount trong một thời gian bình thường.
    Learn {
        mount: PathBuf,
        #[arg(long, default_value_t = 3600)]
        secs: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// So mọi exec với mô hình đã học, báo cặp lạ (chỉ báo, không chặn).
    Watch {
        mount: PathBuf,
        #[arg(long)]
        model: PathBuf,
        /// Báo cả cha chưa từng thấy lúc học.
        #[arg(long)]
        strict: bool,
        #[arg(long, default_value_t = baseline::DEFAULT_MAX_CHILDREN)]
        max_children: usize,
        /// Chỉ canh các dịch vụ này (tên tiến trình, phân cách bằng dấu phẩy).
        /// Khuyên dùng: học thói quen cả máy thì ồn, của từng dịch vụ thì chính xác.
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        #[arg(long)]
        secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum VaultAction {
    /// Tạo kho mới (thư mục 0700, kèm mồi nhử).
    Init { dir: PathBuf },
    /// Tạo khóa: ed25519, ml-dsa-65, hybrid-sign, hybrid-kem.
    Keygen {
        dir: PathBuf,
        name: String,
        #[arg(long, default_value = "hybrid-sign")]
        alg: String,
        /// Lưu seed không mã hóa (chỉ dựa vào quyền file và guard).
        #[arg(long)]
        plain: bool,
        #[arg(long)]
        pass_file: Option<PathBuf>,
    },
    /// Liệt kê khóa trong kho.
    List { dir: PathBuf },
    /// Ký file; ghi chữ ký ra <file>.sig hoặc --out.
    Sign {
        dir: PathBuf,
        name: String,
        file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        pass_file: Option<PathBuf>,
    },
    /// Xác minh chữ ký bằng file khóa công khai (.pub).
    Verify {
        public: PathBuf,
        file: PathBuf,
        #[arg(long)]
        sig: Option<PathBuf>,
    },
    /// Niêm phong file cho người giữ khóa hybrid-kem (chỉ cần .pub).
    Seal { public: PathBuf, input: PathBuf, output: PathBuf },
    /// Mở file đã niêm phong bằng khóa hybrid-kem trong kho.
    Open {
        dir: PathBuf,
        name: String,
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        pass_file: Option<PathBuf>,
    },
    /// Canh kho: chỉ chương trình được phép mới mở được khóa; đọc mồi là bị chặn.
    Guard {
        dir: PathBuf,
        /// Thêm chương trình được mở khóa (khien luôn được).
        #[arg(long)]
        allow: Vec<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        /// Diệt tiến trình đọc mồi.
        #[arg(long)]
        kill_on_decoy: bool,
        #[arg(long)]
        json: bool,
    },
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

        Cmd::Vault { action } => run_vault(action)?,

        Cmd::Baseline { action } => {
            let stop = std::sync::atomic::AtomicBool::new(false);
            match action {
                BaselineAction::Learn { mount, secs, out } => {
                    eprintln!("khien baseline: học trên mount {} trong {secs} giây", execgate::mount_of(&mount).display());
                    let m = baseline::learn(&execgate::mount_of(&mount), secs, &stop)?;
                    m.save(&out)?;
                    println!("đã học {} lần exec, {} chương trình cha; lưu {}", m.execs, m.pairs.len(), out.display());
                }
                BaselineAction::Watch { mount, model, strict, max_children, only, secs, json } => {
                    let m = baseline::Model::load(&model)?;
                    eprintln!("khien baseline: canh theo mô hình {} ({} cha)", model.display(), m.pairs.len());
                    baseline::watch(&execgate::mount_of(&mount), &m, max_children, strict, &only, secs, &stop, |a| {
                        baseline::print_anomaly(&a, json)
                    })?;
                }
            }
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
            execgate::run(&mount, rules, dry_run, &stats, |p, rule| {
                if let Some(rule) = rule {
                    execgate::print_decision(p, rule, dry_run, false);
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

        Cmd::Guard { config, interval_ms, dry_run } => {
            let r = rules::load_shields(shield_path)?;
            let mut cfg = match config {
                Some(p) => khien::config::Config::load(&p)?,
                None => khien::config::Config::default(),
            };
            cfg.dry_run |= dry_run;
            if let Some(ms) = interval_ms {
                cfg.shield.interval_ms = ms;
            }
            guard::run(cfg, r);
        }

        Cmd::Setup { config } => {
            let cfg = khien::config::Config::load(&config)?;
            for line in khien::config::setup(&cfg)? {
                println!("{line}");
            }
        }

        Cmd::Patrol { at, no_save, json } => {
            let changes = patrol::check(&at.dir()?, !no_save)?;
            if json {
                println!("{}", serde_json::json!({ "no_baseline": changes.is_none(), "changes": changes.unwrap_or_default() }));
            } else {
                match changes {
                    None if no_save => println!("Chưa có mốc; chạy không --no-save để lập mốc."),
                    None => println!("Đã lập mốc; lần chạy sau báo chỗ đổi."),
                    Some(c) if c.is_empty() => println!("Không có gì đổi."),
                    Some(c) => c.iter().for_each(patrol::print_change),
                }
            }
        }

        Cmd::Report { at, hours, recent, json } => {
            let r = journal::report(&at.dir()?, hours, recent);
            if json {
                println!("{r}");
            } else {
                journal::print_report(&r);
            }
        }

        Cmd::Mcp { at } => khien::mcp::serve(at.dir()?)?,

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

fn run_vault(action: VaultAction) -> Result<()> {
    use anyhow::{bail, ensure};
    use std::fs;
    match action {
        VaultAction::Init { dir } => {
            vault::Vault::init(&dir)?;
            println!("đã tạo kho {} (kèm mồi nhử)", dir.display());
            eprintln!("canh bằng: khien vault guard {}", dir.display());
        }
        VaultAction::Keygen { dir, name, alg, plain, pass_file } => {
            let v = vault::Vault::open(&dir)?;
            let alg = vault::Alg::parse(&alg)?;
            let pass = vault::read_pass(pass_file.as_deref())?;
            ensure!(
                pass.is_some() || plain,
                "cần mật khẩu để mã hóa khóa (KHIEN_VAULT_PASS hoặc --pass-file); hoặc --plain nếu chấp nhận lưu trần"
            );
            let p = v.keygen(&name, alg, pass.as_deref().map(|p| &p[..]))?;
            println!(
                "đã tạo khóa {name} ({}{}{}), công khai: {}",
                alg.name(),
                if alg.is_post_quantum() { ", hậu lượng tử" } else { "" },
                if pass.is_some() { ", mã hóa" } else { ", KHÔNG mã hóa" },
                p.display()
            );
        }
        VaultAction::List { dir } => {
            let m = vault::Vault::open(&dir)?.manifest()?;
            for k in &m.key {
                println!("{:<20} {:<12} {}", k.name, k.alg, if k.encrypted { "mã hóa" } else { "trần" });
            }
            eprintln!("{} khóa, {} mồi", m.key.len(), m.decoy.len());
        }
        VaultAction::Sign { dir, name, file, out, pass_file } => {
            let v = vault::Vault::open(&dir)?;
            let pass = vault::read_pass(pass_file.as_deref())?;
            let sig = v.sign_file(&name, &file, pass.as_deref().map(|p| &p[..]))?;
            let out = out.unwrap_or_else(|| PathBuf::from(format!("{}.sig", file.display())));
            fs::write(&out, sig)?;
            println!("đã ký: {}", out.display());
        }
        VaultAction::Verify { public, file, sig } => {
            let (alg, pk) = vault::decode_public(&fs::read_to_string(&public)?)?;
            let sig = sig.unwrap_or_else(|| PathBuf::from(format!("{}.sig", file.display())));
            let (salg, s) = vault::decode_sig(&fs::read_to_string(&sig)?)?;
            ensure!(alg == salg, "khóa {} nhưng chữ ký {}", alg.name(), salg.name());
            if vault::verify(alg, &pk, &fs::read(&file)?, &s) {
                println!("HỢP LỆ ({})", alg.name());
            } else {
                println!("KHÔNG HỢP LỆ");
                std::process::exit(1);
            }
        }
        VaultAction::Seal { public, input, output } => {
            let (alg, pk) = vault::decode_public(&fs::read_to_string(&public)?)?;
            if alg != vault::Alg::HybridKem {
                bail!("cần khóa hybrid-kem để niêm phong, đây là {}", alg.name());
            }
            fs::write(&output, vault::seal(&pk, &fs::read(&input)?)?)?;
            println!("đã niêm phong: {}", output.display());
        }
        VaultAction::Open { dir, name, input, output, pass_file } => {
            let v = vault::Vault::open(&dir)?;
            let pass = vault::read_pass(pass_file.as_deref())?;
            let plain = v.unseal_file(&name, &fs::read(&input)?, pass.as_deref().map(|p| &p[..]))?;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&output)?;
            std::io::Write::write_all(&mut f, &plain)?;
            println!("đã mở: {}", output.display());
        }
        VaultAction::Guard { dir, allow, dry_run, kill_on_decoy, json } => {
            let v = vault::Vault::open(&dir)?;
            let cfg = vault::GuardConfig { allow, dry_run, kill_on_decoy };
            eprintln!("khien vault guard: canh {}{}", dir.display(), if dry_run { " (chế độ thử)" } else { "" });
            let stop = std::sync::atomic::AtomicBool::new(false);
            vault::guard(&v, &cfg, &stop, |a| vault::print_access(a, json))?;
        }
    }
    Ok(())
}
