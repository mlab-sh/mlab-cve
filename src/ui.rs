use crate::api::{CveItem, CveSearchResult};
use colored::*;

pub const BANNER: &str = r#"
   ┳┳┓┓ ┏┓┳┓   ┏┓┓ ┏┓
   ┃┃┃┃ ┣┫┣┫───┃ ┃┃ ┣
   ┛ ┗┗┛┛┗┻┛   ┗┛┗┛┗┛
    vuln.mlab.sh client
"#;

pub fn print_banner() {
    println!("{}", BANNER.cyan().bold());
}

pub fn severity_color(sev: &str) -> ColoredString {
    match sev.to_uppercase().as_str() {
        "CRITICAL" => sev.bright_white().on_red().bold(),
        "HIGH" => sev.red().bold(),
        "MEDIUM" => sev.yellow().bold(),
        "LOW" => sev.green().bold(),
        _ => sev.dimmed(),
    }
}

fn score_str(score: Option<f64>) -> String {
    match score {
        Some(s) => format!("{:>4.1}", s),
        None => " n/a".to_string(),
    }
}

fn severity_str(sev: &Option<String>) -> ColoredString {
    match sev {
        Some(s) => severity_color(s),
        None => "UNKNOWN".dimmed(),
    }
}

pub fn print_search_summary(res: &CveSearchResult, query: &str) {
    let shown = res.cves.len();
    println!(
        "{} {} {} {}",
        "▸".cyan(),
        format!("{} results", res.total_results).bold(),
        format!("(showing {} from index {})", shown, res.start_index).dimmed(),
        if query.is_empty() {
            "".to_string()
        } else {
            format!("for «{}»", query).italic().to_string()
        }
    );
    println!("{}", "─".repeat(72).dimmed());
}

pub fn print_cve_row(c: &CveItem) {
    let kev = if c.in_kev {
        " ⚑KEV".bright_white().on_red().to_string()
    } else {
        String::new()
    };
    let epss = match c.epss_score {
        Some(s) => format!(" EPSS {:.2}", s).dimmed().to_string(),
        None => String::new(),
    };
    println!(
        "{} {} [{}] {}{}{}",
        c.id.bright_cyan().bold(),
        score_str(c.cvss_score).bold(),
        severity_str(&c.cvss_severity),
        c.published
            .split('T')
            .next()
            .unwrap_or(&c.published)
            .dimmed(),
        kev,
        epss,
    );
    let desc = textwrap::fill(c.description.trim(), 72);
    for line in desc.lines().take(3) {
        println!("  {}", line);
    }
    println!();
}

pub fn print_search_result(res: &CveSearchResult, query: &str) {
    print_search_summary(res, query);
    if res.cves.is_empty() {
        println!("{}", "  (no results)".dimmed());
        return;
    }
    for c in &res.cves {
        print_cve_row(c);
    }
}

pub fn print_cve_detail(c: &CveItem) {
    let bar = "═".repeat(72);
    println!("{}", bar.cyan());
    println!(
        "  {}  {}  [{}]",
        c.id.bright_cyan().bold(),
        score_str(c.cvss_score).bold(),
        severity_str(&c.cvss_severity),
    );
    println!("{}", bar.cyan());

    field("Published", &c.published);
    field("Last modified", &c.last_modified);
    field("Status", &c.status);
    if let Some(v) = &c.cvss_vector {
        field("CVSS vector", v);
    }
    if let Some(s) = c.epss_score {
        let pct = c
            .epss_percentile
            .map(|p| format!(" (pct {:.2})", p))
            .unwrap_or_default();
        field("EPSS", &format!("{:.4}{}", s, pct));
    }
    if c.in_kev {
        let kev_line = format!(
            "YES  added={}  due={}",
            c.kev_date_added.clone().unwrap_or_else(|| "?".into()),
            c.kev_due_date.clone().unwrap_or_else(|| "?".into()),
        );
        field("CISA KEV", &kev_line.red().bold().to_string());
    }
    if !c.weaknesses.is_empty() {
        field("CWE", &c.weaknesses.join(", "));
    }

    println!("\n  {}", "Description".bold().underline());
    let desc = textwrap::fill(c.description.trim(), 70);
    for line in desc.lines() {
        println!("    {}", line);
    }

    if !c.cvss_breakdown.is_empty() {
        println!("\n  {}", "CVSS Breakdown".bold().underline());
        for comp in &c.cvss_breakdown {
            println!(
                "    {} ({}) = {} {}",
                comp.code.cyan(),
                comp.name.dimmed(),
                comp.value_code.yellow().bold(),
                format!("[{}]", comp.value).dimmed(),
            );
        }
    }

    if !c.affected_products.is_empty() {
        println!("\n  {}", "Affected products".bold().underline());
        for p in c.affected_products.iter().take(20) {
            println!("    • {}", p);
        }
        if c.affected_products.len() > 20 {
            println!(
                "    {}",
                format!("… {} more", c.affected_products.len() - 20).dimmed()
            );
        }
    }

    if !c.references.is_empty() {
        println!("\n  {}", "References".bold().underline());
        for r in c.references.iter().take(15) {
            let tags = if r.tags.is_empty() {
                String::new()
            } else {
                format!(" {}", format!("[{}]", r.tags.join(",")).dimmed())
            };
            println!("    {} {}{}", "↗".cyan(), r.url, tags);
        }
        if c.references.len() > 15 {
            println!(
                "    {}",
                format!("… {} more", c.references.len() - 15).dimmed()
            );
        }
    }
    println!("{}", bar.cyan());
}

fn field(label: &str, value: &str) {
    println!("  {:<14} {}", format!("{}:", label).bold(), value);
}
