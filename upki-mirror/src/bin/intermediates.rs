use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use aws_lc_rs::digest::{SHA256, digest};
use clap::Parser;
use eyre::{Context, Report, anyhow};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use upki::revocation::{Manifest, ManifestFile};
use x509_parser::prelude::{FromDer, X509Certificate};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Report> {
    let opts = Opts::try_parse()?;

    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(opts.http_timeout_secs))
        .user_agent(format!(
            "{}/{} ({})",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION"),
            env!("CARGO_PKG_REPOSITORY")
        ))
        .build()
        .wrap_err("failed to create HTTP client")?;

    let response = client
        .get("https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=MozillaAllUnexpiredPEMs")
        .send()
        .await
        .wrap_err("records request failed")?;

    if !response.status().is_success() {
        return Err(anyhow!(
            "HTTP error for records request: {}",
            response.status()
        ));
    }

    let csv_bytes = response
        .bytes()
        .await
        .wrap_err("failed to receive CSV body")?;

    let rows = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(&mut csv_bytes.as_ref())
        .into_deserialize::<CertificateData>()
        .collect::<Result<Vec<_>, _>>()
        .wrap_err("failed to parse CSV")?;

    println!("we have {} rows", rows.len());

    // Subject names of the roots, and of the intermediates that chain to a root.
    let mut trusted = HashSet::new();
    let mut root_count = 0usize;
    let mut candidates = Vec::new();
    let mut revoked_count = 0usize;
    let mut other_count = 0usize;
    let mut wrong_usage_count = 0usize;

    for row in rows {
        let der = row.check_hash()?;

        if !row.is_unrevoked() {
            revoked_count += 1;
            continue;
        }

        let (_, cert) = X509Certificate::from_der(&der)
            .wrap_err_with(|| format!("cannot parse certificate in {row:?}"))?;

        match row.record_type {
            RecordType::Root => {
                trusted.insert(cert.subject().as_raw().to_vec());
                root_count += 1;
            }
            RecordType::Intermediate if !allows_server_auth(&cert)? => wrong_usage_count += 1,
            RecordType::Intermediate => candidates.push(Candidate {
                subject: cert.subject().as_raw().to_vec(),
                issuer: cert.issuer().as_raw().to_vec(),
                row,
            }),
            RecordType::Other => other_count += 1,
        }
    }

    // Keep each candidate whose issuer is a root or a candidate that is already
    // kept. The report doesn't list issuers before the certificates they issue,
    // so repeat until a pass keeps no more candidates.
    let mut intermediates = Vec::new();
    loop {
        let (chained, rest) = candidates
            .into_iter()
            .partition::<Vec<_>, _>(|c| trusted.contains(&c.issuer));
        candidates = rest;

        if chained.is_empty() {
            break;
        }

        for c in chained {
            trusted.insert(c.subject);
            intermediates.push(c.row);
        }
    }

    println!("skipped {revoked_count} revoked rows and {other_count} rows of unknown type");
    println!("skipped {wrong_usage_count} intermediates not usable for server authentication");
    println!(
        "skipped {} intermediates that do not chain to a root",
        candidates.len()
    );
    println!(
        "we have {root_count} roots and {} intermediates",
        intermediates.len()
    );

    if intermediates.is_empty() {
        return Err(anyhow!("no intermediates left after filtering"));
    }

    // we bucket intermediates into up to 256 files, by the first byte of the
    // sha256-hash of their DER value.
    //
    // that means the manifest contains up to 256 items, and the filenames are small.
    let mut buckets: HashMap<u8, Vec<CertificateData>> = HashMap::new();

    // The report can list the same certificate more than once.
    let mut seen = HashSet::new();
    let mut duplicates = 0usize;

    for i in intermediates {
        if !seen.insert(i.sha256) {
            duplicates += 1;
            continue;
        }

        let bucket = i.sha256[0];
        buckets
            .entry(bucket)
            .or_default()
            .push(i);
    }

    println!("skipped {duplicates} duplicate intermediates");

    let mut files = Vec::new();
    for (bucket, certs) in buckets {
        let filename = format!("{bucket:02x?}.pem",);

        let mut contents = String::new();
        for inter in certs {
            contents.push_str(&inter.pem);
            contents.push('\n');
        }

        fs::write(opts.output_dir.join(&filename), &contents).wrap_err("cannot write PEM file")?;
        let hash = digest(&SHA256, contents.as_bytes());

        files.push(ManifestFile {
            filename,
            size: contents.len(),
            hash: hash.as_ref().to_vec(),
        });
    }

    let manifest = Manifest {
        generated_at: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        comment: opts.manifest_comment.clone(),
        files,
    };
    let output_filename = opts.output_dir.join("manifest.json");
    fs::write(
        output_filename,
        serde_json::to_string(&manifest)
            .wrap_err("cannot encode JSON manifest")?
            .as_bytes(),
    )
    .wrap_err_with(|| "cannot write manifest to {output_filename:?}")?;

    Ok(())
}

#[derive(Debug, Parser)]
struct Opts {
    /// Where to write output files.  This must exist.
    output_dir: PathBuf,

    /// Timeout in seconds for all HTTP requests.
    #[clap(long, default_value_t = 10)]
    http_timeout_secs: u64,

    /// Comment included in output manifest.
    #[clap(long, default_value = "")]
    manifest_comment: String,
}

/// One row of the `MozillaAllUnexpiredPEMs` report from the Common CA
/// Database (CCADB).
#[non_exhaustive]
#[derive(Debug, Clone, Hash, Eq, PartialEq, Deserialize)]
struct CertificateData {
    #[serde(rename = "SHA_256_Fingerprint", with = "hex::serde")]
    sha256: [u8; 32],

    #[serde(rename = "X.509_Certificate_PEM")]
    pem: String,

    #[serde(rename = "RecordType.Name")]
    record_type: RecordType,

    #[serde(rename = "Revocation_Status__c")]
    revocation_status: String,
}

impl CertificateData {
    /// Checks that the row's fingerprint is the SHA-256 hash of its certificate.
    fn check_hash(&self) -> Result<CertificateDer<'static>, Report> {
        let der = CertificateDer::from_pem_slice(self.pem.as_bytes())
            .wrap_err_with(|| format!("cannot parse PEM in {self:?}"))?;

        let actual_hash = digest(&SHA256, &der);
        if self.sha256 != actual_hash.as_ref() {
            return Err(anyhow!("cert {self:?} does not have correct hash"));
        }

        Ok(der)
    }

    /// Returns whether the report lists the certificate as not revoked.
    ///
    /// The status of a root is empty and the status of an unrevoked
    /// intermediate is `Not Revoked`. Any other status means revoked.
    fn is_unrevoked(&self) -> bool {
        matches!(self.revocation_status.as_str(), "" | "Not Revoked")
    }
}

/// An intermediate that might chain to a root.
struct Candidate {
    row: CertificateData,

    /// The DER encoding of the subject name.
    subject: Vec<u8>,

    /// The DER encoding of the issuer name.
    issuer: Vec<u8>,
}

/// Returns whether the extended key usage (EKU) extension of a certificate
/// permits server authentication.
///
/// A certificate without an EKU extension permits every usage.
fn allows_server_auth(cert: &X509Certificate<'_>) -> Result<bool, Report> {
    Ok(
        match cert
            .extended_key_usage()
            .wrap_err("cannot parse extended key usage")?
        {
            Some(eku) => eku.value.server_auth || eku.value.any,
            None => true,
        },
    )
}

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq, Deserialize)]
enum RecordType {
    #[serde(rename = "Root Certificate")]
    Root,

    #[serde(rename = "Intermediate Certificate")]
    Intermediate,

    #[serde(other)]
    Other,
}
