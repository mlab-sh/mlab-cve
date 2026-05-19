use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::time::Duration;

pub const BASE_URL: &str = "https://vuln.mlab.sh";

#[derive(Debug, Deserialize)]
pub struct CveSearchResult {
    pub total_results: u32,
    pub results_per_page: u32,
    pub start_index: u32,
    pub cves: Vec<CveItem>,
}

#[derive(Debug, Deserialize)]
pub struct CveItem {
    pub id: String,
    pub description: String,
    pub published: String,
    pub last_modified: String,
    pub status: String,
    pub cvss_score: Option<f64>,
    pub cvss_severity: Option<String>,
    pub cvss_vector: Option<String>,
    #[serde(default)]
    pub cvss_breakdown: Vec<CvssComponent>,
    #[serde(default)]
    pub references: Vec<CveReference>,
    #[serde(default)]
    pub weaknesses: Vec<String>,
    #[serde(default)]
    pub affected_products: Vec<String>,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    #[serde(default)]
    pub in_kev: bool,
    pub kev_date_added: Option<String>,
    pub kev_due_date: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CveReference {
    pub url: String,
    #[allow(dead_code)]
    pub source: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CvssComponent {
    pub code: String,
    pub name: String,
    pub value_code: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
struct ApiError {
    error: String,
}

pub struct Client {
    http: reqwest::blocking::Client,
    base: String,
}

impl Client {
    pub fn new() -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .user_agent(concat!("mlab-cve/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            base: BASE_URL.to_string(),
        })
    }

    fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T> {
        let url = format!("{}{}", self.base, path);
        let resp = self.http.get(&url).query(query).send()?;
        let text = resp.text()?;

        // The API may return an error object instead of the expected payload.
        if let Ok(err) = serde_json::from_str::<ApiError>(&text) {
            return Err(anyhow!("API error: {}", err.error));
        }
        serde_json::from_str::<T>(&text).map_err(|e| {
            anyhow!(
                "failed to parse response: {} — body: {}",
                e,
                truncate(&text, 200)
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search(
        &self,
        q: &str,
        page: u32,
        limit: u32,
        severity: Option<&str>,
        date_start: Option<&str>,
        date_end: Option<&str>,
        exact: bool,
    ) -> Result<CveSearchResult> {
        let mut params: Vec<(&str, String)> = vec![
            ("q", q.to_string()),
            ("page", page.to_string()),
            ("limit", limit.to_string()),
            ("exact", (if exact { "1" } else { "0" }).to_string()),
        ];
        if let Some(s) = severity {
            params.push(("severity", s.to_string()));
        }
        if let Some(d) = date_start {
            params.push(("dateStart", d.to_string()));
        }
        if let Some(d) = date_end {
            params.push(("dateEnd", d.to_string()));
        }
        self.get_json("/api/v1/cve", &params)
    }

    pub fn latest(&self) -> Result<CveSearchResult> {
        self.get_json("/api/v1/cve/latest", &[])
    }

    pub fn detail(&self, id: &str) -> Result<CveItem> {
        let path = format!("/api/v1/cve/{}", id);
        self.get_json(&path, &[])
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}
