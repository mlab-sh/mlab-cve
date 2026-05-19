mod api;
mod ui;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "mlab-cve",
    version,
    about = "CLI client for vuln.mlab.sh — search CVEs from your terminal"
)]
struct Cli {
    /// Suppress the banner.
    #[arg(long, global = true)]
    no_banner: bool,

    /// Emit raw JSON instead of pretty output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Search CVEs by keyword (product, vendor, free text, CVE ID).
    Search {
        /// Keyword(s) to search.
        query: Vec<String>,
        /// Page index (0-based).
        #[arg(short, long, default_value_t = 0)]
        page: u32,
        /// Results per page (max 100).
        #[arg(short, long, default_value_t = 20)]
        limit: u32,
        /// Filter by severity.
        #[arg(short, long, value_enum)]
        severity: Option<Severity>,
        /// Lower bound on published date (YYYY-MM-DD).
        #[arg(long)]
        from: Option<String>,
        /// Upper bound on published date (YYYY-MM-DD).
        #[arg(long)]
        to: Option<String>,
        /// Exact match instead of fuzzy.
        #[arg(short = 'x', long)]
        exact: bool,
    },
    /// Show the 40 latest CVEs.
    Latest,
    /// Show details for a specific CVE ID.
    Show {
        /// CVE identifier, e.g. CVE-2024-3094.
        id: String,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    fn as_api(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
}

fn main() {
    let cli = Cli::parse();

    if !cli.no_banner && !cli.json {
        ui::print_banner();
    }

    if let Err(e) = run(&cli) {
        eprintln!("{} {:#}", "error:".red().bold(), e);
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<()> {
    let client = api::Client::new()?;

    match &cli.cmd {
        Cmd::Search {
            query,
            page,
            limit,
            severity,
            from,
            to,
            exact,
        } => {
            let q = query.join(" ");
            let res = client.search(
                &q,
                *page,
                *limit,
                severity.map(|s| s.as_api()),
                from.as_deref(),
                to.as_deref(),
                *exact,
            )?;
            if cli.json {
                emit_search(&res)?;
            } else {
                ui::print_search_result(&res, &q);
            }
        }
        Cmd::Latest => {
            let res = client.latest()?;
            if cli.json {
                emit_search(&res)?;
            } else {
                ui::print_search_result(&res, "latest");
            }
        }
        Cmd::Show { id } => {
            let item = client.detail(id)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&ItemOut::from(&item))?);
            } else {
                ui::print_cve_detail(&item);
            }
        }
    }
    Ok(())
}

fn emit_search(r: &api::CveSearchResult) -> Result<()> {
    let out = SearchOut::from(r);
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[derive(Serialize)]
struct SearchOut<'a> {
    total_results: u32,
    results_per_page: u32,
    start_index: u32,
    cves: Vec<ItemOut<'a>>,
}

impl<'a> From<&'a api::CveSearchResult> for SearchOut<'a> {
    fn from(r: &'a api::CveSearchResult) -> Self {
        Self {
            total_results: r.total_results,
            results_per_page: r.results_per_page,
            start_index: r.start_index,
            cves: r.cves.iter().map(ItemOut::from).collect(),
        }
    }
}

#[derive(Serialize)]
struct ItemOut<'a> {
    id: &'a str,
    description: &'a str,
    published: &'a str,
    last_modified: &'a str,
    status: &'a str,
    cvss_score: Option<f64>,
    cvss_severity: Option<&'a str>,
    cvss_vector: Option<&'a str>,
    weaknesses: &'a [String],
    affected_products: &'a [String],
    epss_score: Option<f64>,
    epss_percentile: Option<f64>,
    in_kev: bool,
}

impl<'a> From<&'a api::CveItem> for ItemOut<'a> {
    fn from(c: &'a api::CveItem) -> Self {
        Self {
            id: &c.id,
            description: &c.description,
            published: &c.published,
            last_modified: &c.last_modified,
            status: &c.status,
            cvss_score: c.cvss_score,
            cvss_severity: c.cvss_severity.as_deref(),
            cvss_vector: c.cvss_vector.as_deref(),
            weaknesses: &c.weaknesses,
            affected_products: &c.affected_products,
            epss_score: c.epss_score,
            epss_percentile: c.epss_percentile,
            in_kev: c.in_kev,
        }
    }
}
